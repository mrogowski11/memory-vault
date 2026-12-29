"""Service public seams against genuine isolated native roots and host controls."""

import base64
import errno
import http.client
import json
import multiprocessing
import os
import pty
import select
import socket
import subprocess
import time
import warnings
from collections.abc import Callable, Generator
from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Literal, cast

import pytest
from test_native_capture import (
    CANDIDATE,
    CANDIDATE_BINARY,
    candidate_access,
    independent_current_access,
    wait_idle,
)

from work_memory_runtime.capture_authority import (
    CaptureAuthority,
    CaptureDenied,
    MemoryCaptureGrant,
    PreparedCapture,
    Proposal,
    RootScope,
    SealedProposal,
)
from work_memory_runtime.capture_service import (
    AutomaticCapturePolicy,
    CaptureService,
    ClientDeliveryPolicy,
    DeliveryHandle,
    HostControl,
    ServiceContext,
)
from work_memory_runtime.deployment_config import _typed_capture_example
from work_memory_runtime.host_proofs import TrustedToolRule
from work_memory_runtime.memory import (
    Citation,
    DailyChange,
    DailyOutcome,
    Evidence,
    FollowUp,
    JobPlan,
    NoteRef,
    NoteUpdate,
    Observation,
    ObservationOperation,
    PreferenceChange,
    PreferenceOperation,
    ProjectField,
    ProjectOperation,
    ProjectUpdate,
    Publication,
    PublicationChange,
    ReadAccess,
    RecallRequest,
    Router,
    TaskFacts,
    canonical_job_payload,
)
from work_memory_runtime.memory.checkpoints import RootSpanCoverage
from work_memory_runtime.native_capture import (
    EMPTY_ANALYSIS_PAYLOAD,
    NativeAccess,
    NativeCapture,
    NativeMessage,
    NativeOrigin,
    NativeProofCollection,
    NativeRoot,
    NativeRuntimeProfile,
    NativeSpan,
)
from work_memory_runtime.support import (
    Deadline,
    JSONValue,
    ProviderReply,
    ProviderRequest,
)
from work_memory_runtime.worker_runtime import (
    WorkerRuntime,
    object_list,
    one_tool,
    start_runtime,
    text_field,
    user_text,
)


@dataclass
class OfficialClientPeer:
    """Official TUI peer for transport regressions only, not display proof."""

    policy: ClientDeliveryPolicy
    write_fd: int
    read_fd: int
    terminal_fd: int
    process: subprocess.Popen[bytes]
    _write_lock: Lock = field(default_factory=Lock)
    _read_lock: Lock = field(default_factory=Lock)
    _sequence: int = 0
    _buffer: bytearray = field(default_factory=bytearray)
    _responses: dict[int, dict[str, object]] = field(default_factory=dict)

    def request(
        self, path: str, body: object, token: str, *, loss: str = ""
    ) -> tuple[int, object]:
        """Issue existing body from the genuine selected peer; errors/uncertainty raise.

        path/body/token are fixture transport inputs, never grants. loss selects
        deliberate request loss. Return actual decoded status/body, not fake ACKs.
        The private test channel has a10s bound; backend budgets remain unchanged.
        """
        deadline = Deadline.after(10)
        with self._write_lock:
            self._sequence += 1
            sequence = self._sequence
            packet = (
                json.dumps(
                    {
                        "fixture_id": sequence,
                        "path": path,
                        "body": body,
                        "token": token,
                        "loss": loss,
                    }
                ).encode()
                + b"\n"
            )
            deadline.remaining()
            offset = 0
            while offset < len(packet):
                deadline.remaining()
                offset += os.write(self.write_fd, packet[offset:])
        while True:
            with self._read_lock:
                result = self._responses.pop(sequence, None)
                if result is not None:
                    break
                assert self.process.poll() is None, "Official TUI peer exited"
                ready, _, _ = select.select(
                    [self.read_fd, self.terminal_fd],
                    [],
                    [],
                    min(0.05, deadline.remaining()),
                )
                if self.terminal_fd in ready:
                    os.read(self.terminal_fd, 65536)
                if self.read_fd in ready:
                    chunk = os.read(self.read_fd, 65536)
                    if not chunk:
                        raise OSError("Official peer fixture channel closed")
                    self._buffer.extend(chunk)
                    while b"\n" in self._buffer:
                        line, _, tail = self._buffer.partition(b"\n")
                        self._buffer[:] = tail
                        received = json.loads(line)
                        self._responses[int(received.pop("fixture_id"))] = received
            time.sleep(min(0.001, deadline.remaining()))
        if result.get("fixture_error"):
            raise OSError(str(result["fixture_error"]))
        if result.get("uncertain"):
            raise OSError("Actual official peer response incomplete")
        code = result["code"]
        assert type(code) is int, "Authentic numeric peer response required"
        return code, result["body"]


CLIENT_PEERS: dict[CaptureService, OfficialClientPeer] = {}


@contextmanager
def official_client_peer(
    runtime: WorkerRuntime, access: NativeAccess
) -> Generator[OfficialClientPeer, None, None]:
    """Launch independently pinned real official TUI for protocol-only peer requests.

    runtime/access supply owned service/current cold profile. Yield selected peer
    and its protected policy. Native/PTY/I/O/deadline errors propagate. No frame,
    focused output or cadence proof is inferred from this transport helper.
    """
    profile = access.runtime_profile
    assert isinstance(profile, NativeRuntimeProfile)
    directory = runtime.directory / "client-bootstrap"
    directory.mkdir(mode=0o700)
    verifier = directory / "tui.tsx"
    verifier.write_bytes(
        (
            Path(__file__).parent.parent / "background/capture-client/tui.tsx"
        ).read_bytes()
    )
    verifier.chmod(0o600)
    bootstrap = directory / "client-runtime-bootstrap.json"
    data = {
        "version": 1,
        "purpose": "native-runtime-bootstrap",
        "app_version": CANDIDATE.version,
        "family": CANDIDATE.family,
        "family_revision": profile.family_revision,
        "loading": "official-embedded",
        "executable_path": str(profile.executable),
        "executable_sha256": CANDIDATE.sha256,
    }
    bootstrap.write_text(
        json.dumps(
            {
                "data": data,
                "sha256": sha256(json.dumps(data, sort_keys=True).encode()).hexdigest(),
            }
        )
    )
    bootstrap.chmod(0o600)
    entry = directory / "entry.mjs"
    entry.write_text("""import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import verifier from './tui.tsx';
const dir=import.meta.dirname;
export default {id:'official-peer-protocol-fixture',async setup(ctx){
  if(ctx.app.version!=='2.4.4'||typeof verifier.setup!=='function')
    throw new Error('Actual reviewed official target TUI required');
  fs.writeFileSync(dir+'/peer-ready',JSON.stringify({pid:process.pid,version:ctx.app.version}),{mode:0o600});
  let input='';let socketPath;
  const reader=fs.createReadStream('',{
    fd:Number(process.env.PEER_INPUT_FD),autoClose:false});
  reader.on('data',chunk=>{input+=chunk.toString();let end;
    while((end=input.indexOf('\\n'))>=0){
      const packet=JSON.parse(input.slice(0,end));input=input.slice(end+1);
      const reply=value=>fs.writeSync(Number(process.env.PEER_REPLY_FD),
        JSON.stringify({...value,fixture_id:packet.fixture_id})+'\\n');
      (async()=>{try{
        // Retain the established transport address, not a mutated descriptor.
        // The backend still independently checks its descriptor on every request.
        socketPath??=JSON.parse(fs.readFileSync(dir+'/client-ingress.json','utf8'))
          .data.endpoint.slice(5);
        const raw=JSON.stringify(packet.body);
        if(packet.loss==='before-acceptance'||packet.loss==='response-body'){
          const result=await new Promise((resolve,reject)=>{
            const peer=net.createConnection(socketPath);
            let pending=Buffer.alloc(0),statusLine='',code,headers=[],
              complete=false,bodyBytes=0,length;
            peer.on('data',chunk=>{try{
              if(complete){bodyBytes+=chunk.length;return;}
              pending=Buffer.concat([pending,chunk]);
              while(!complete){
                const end=pending.indexOf(10);
                if(end<0){if(pending.length>4096)
                  throw new Error('Authentic response line exceeds4096');break;}
                const line=pending.subarray(0,end+1);pending=pending.subarray(end+1);
                if(!line.length||line.length>4096)
                  throw new Error('Nonempty bounded authentic response line required');
                const text=line.toString('latin1');
                if(!statusLine){
                  statusLine=text;const match=/^HTTP\\/1\\.[01] ([0-9]{3}) /.exec(text);
                  if(!match)throw new Error('Authentic response status required');
                  code=Number(match[1]);continue;
                }
                if(headers.length>=64)
                  throw new Error('Authentic response exceeds64headers');
                headers.push(text);
                if(text==='\\r\\n'){
                  const lengths=headers.filter(row=>/^content-length:/i.test(row));
                  if(lengths.length!==1||!/^content-length:\\s*[0-9]+\\r\\n$/i.test(lengths[0]))
                    throw new Error('Authentic bounded Content-Length required');
                  length=Number(lengths[0].split(':')[1].trim());
                  if(!Number.isSafeInteger(length)||length<0||length>131072)
                    throw new Error('Authentic response body bound required');
                  complete=true;bodyBytes+=pending.length;pending=Buffer.alloc(0);
                }else if(headers.length===64)
                  throw new Error('Bounded authentic response headers required');
              }
            }catch(error){peer.destroy(error);}});
            peer.on('error',reject);peer.on('connect',()=>{
              peer.end('POST '+packet.path+' HTTP/1.0\\r\\nAuthorization: Bearer '+
                packet.token+'\\r\\nContent-Length: '+Buffer.byteLength(raw)+
                '\\r\\nContent-Type: application/json\\r\\n\\r\\n'+
                (packet.loss==='before-acceptance'?raw.slice(0,-1):raw));});
            peer.setTimeout(8000,()=>peer.destroy(new Error('peer input timeout')));
            peer.on('end',()=>{
              if(!complete){reject(new Error(
                'Nonempty complete authentic response headers required'));return;}
              resolve({code,body:{status_line:statusLine,headers,
                received_body_bytes:bodyBytes,content_length:length,
                incomplete:bodyBytes<length}});
            });});
          reply(result);return;
        }
        const result=await new Promise((resolve,reject)=>{
          const request=http.request({socketPath,path:packet.path,method:'POST',
            headers:{Authorization:'Bearer '+packet.token,
              'Content-Length':Buffer.byteLength(raw)}},response=>{
              let body='';response.on('data',chunk=>body+=chunk.toString());
              response.on('aborted',()=>resolve({uncertain:true}));
              response.on('error',()=>resolve({uncertain:true}));
              response.on('end',()=>{try{resolve({code:response.statusCode,body:JSON.parse(body)})}
                catch{resolve({uncertain:true})}});});
          request.setTimeout(8000,()=>request.destroy(
            new Error('bounded peer request')));
          request.on('error',reject);request.end(raw);
        });reply(result);
      }catch(error){reply(packet.loss?{fixture_error:error.message}:{uncertain:true})}})();
    }});
  return ()=>reader.destroy();
}};
""")
    entry.chmod(0o600)
    manifest = directory / "package.json"
    manifest.write_text(
        '{"name":"official-peer-protocol-fixture","type":"module","exports":{"./tui":"./entry.mjs"}}'
    )
    manifest.chmod(0o600)
    cli = profile.configuration.parent / "cli.json"
    cli.write_text(json.dumps({"plugins": [str(directory)]}))
    cli.chmod(0o600)
    environment = {"PATH": os.environ.get("PATH", os.defpath)}
    for name, child in {
        "HOME": "home",
        "XDG_CONFIG_HOME": "config",
        "XDG_DATA_HOME": "data",
        "XDG_STATE_HOME": "state",
        "XDG_CACHE_HOME": "cache",
        "XDG_RUNTIME_DIR": "runtime",
        "TMPDIR": "tmp",
    }.items():
        environment[name] = str(runtime.directory / child)
    environment.update(
        {
            "OPENCODE_CONFIG_DIR": str(profile.configuration.parent),
            "OPENCODE_CONFIG_PROJECT_DISABLE": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE": "1",
            "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS": "1",
            "OPENCODE_DISABLE_AUTOUPDATE": "1",
            "OPENCODE_DISABLE_MODELS_FETCH": "1",
            "OPENCODE_DISABLE_FREE_MODELS": "1",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
        }
    )
    password = (
        base64.b64decode(access.authorization.removeprefix("Basic "))
        .decode()
        .split(":", 1)[1]
    )
    environment.update(
        {"OPENCODE_PASSWORD": password, "OPENCODE_SERVER_PASSWORD": password}
    )
    inputs_read, inputs_write = os.pipe()
    replies_read, replies_write = os.pipe()
    master, slave = pty.openpty()
    environment.update(
        {"PEER_INPUT_FD": str(inputs_read), "PEER_REPLY_FD": str(replies_write)}
    )
    diagnostic = directory / "peer-stderr"
    process: subprocess.Popen[bytes] | None = None
    try:
        with diagnostic.open("wb") as errors:
            process = subprocess.Popen(
                [str(CANDIDATE_BINARY), "--server", access.url],
                cwd=runtime.project,
                env=environment,
                stdin=slave,
                stdout=slave,
                stderr=errors,
                pass_fds=(inputs_read, replies_write),
            )
        deadline = Deadline.after(15)
        while not (directory / "peer-ready").exists():
            assert process.poll() is None, diagnostic.read_text()
            if select.select([master], [], [], min(0.05, deadline.remaining()))[0]:
                os.read(master, 65536)
        ready = json.loads((directory / "peer-ready").read_text())
        assert ready == {"pid": process.pid, "version": CANDIDATE.version}
        policy = directory / "policy.json"
        policy.write_text(
            json.dumps(
                {
                    "version": 1,
                    "purpose": "native-digest-delivery",
                    "pid": process.pid,
                    "command_revision": sha256(
                        Path(f"/proc/{process.pid}/cmdline").read_bytes()
                    ).hexdigest(),
                    "sources": [
                        {
                            "path": str(path),
                            "revision": sha256(path.read_bytes()).hexdigest(),
                        }
                        for path in (entry, verifier, manifest, cli, bootstrap)
                    ],
                }
            )
        )
        policy.chmod(0o600)
        selected = ClientDeliveryPolicy(
            policy,
            sha256(policy.read_bytes()).hexdigest(),
            directory,
            runtime_profile=profile,
        )
        yield OfficialClientPeer(selected, inputs_write, replies_read, master, process)
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for fd in (
            master,
            slave,
            inputs_read,
            inputs_write,
            replies_read,
            replies_write,
        ):
            os.close(fd)


@pytest.fixture
def service(
    request: pytest.FixtureRequest,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[WorkerRuntime, CaptureService], None, None]:
    plugin = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    monkeypatch.setenv("WORKER_GATE_OPENCODE", str(CANDIDATE_BINARY))
    if getattr(request, "param", None) in (
        "span",
        "span-automatic",
        "span-daily",
        "span-proof-all",
        "candidate226-span-proof",
    ):
        source = tmp_path / "held-service-span.mjs"
        source.write_text(
            plugin.read_text().replace(
                "async setup(ctx) {",
                """async setup(ctx) {
    const fs = await import('node:fs/promises');
    await ctx.session.hook('compaction', async (event) => {
      const selectors = event.messages.filter(m => m.id).map(m => ({
        id: m.id, role: m.role, text: typeof m.content === 'string' ? m.content
          : m.content.filter(p => p.type === 'text').map(p => p.text).join(''),
      }));
      await fs.writeFile(ctx.options.directory + '/span-hook.json',
        JSON.stringify(selectors));
      const until = Date.now() + 15000;
      while (true) {
        try { await fs.access(ctx.options.directory + '/span-release'); break; }
        catch {}
        if (Date.now() > until) throw new Error('bounded fixture admission timeout');
        await new Promise(resolve => setTimeout(resolve, 20));
      }
    });
""",
            )
        )
        plugin = source
    with (
        start_runtime(
            plugin_source=plugin,
            plugin_options={"operation": "memory_propose", "originRegistry": True},
        ) as runtime,
        ExitStack() as profiles,
    ):
        vault = runtime.directory / "service-vault"
        (vault / "wiki/allowed").mkdir(parents=True)
        state = runtime.directory / "service-state"
        state.mkdir(mode=0o700)
        control = runtime.directory / "service-control"
        control.mkdir(mode=0o700)
        profile = runtime.directory / "service-profile.json"
        profile.write_text('{"synthetic":"protected-loopback"}')
        profile.chmod(0o600)
        automatic = None
        if getattr(request, "param", None) in (
            "automatic",
            "daily",
            "span-automatic",
            "span-daily",
            "proof-all",
            "span-proof-all",
            "candidate226",
            "candidate226-span-proof",
        ):
            policy = runtime.directory / "capture-policy.json"
            policy.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "purpose": "evidenced-memory",
                        "mode": "work-plan",
                        "targets": [
                            {
                                "kind": "preference-v1",
                                "destination": "wiki/allowed/Preference.md",
                            },
                            {
                                "kind": "project-v1",
                                "destination": "wiki/allowed/Project.md",
                            },
                        ],
                    }
                )
            )
            policy.chmod(0o600)
            if request.param in (
                "proof-all",
                "span-proof-all",
                "candidate226-span-proof",
            ):
                (vault / "dev/daily").mkdir(parents=True)
                (vault / "dev/projects").mkdir(parents=True)
                day = datetime.now(UTC).date().isoformat()
                policy.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "purpose": "evidenced-memory",
                            "mode": "work-build",
                            "targets": [
                                {"kind": "daily", "destination": f"dev/daily/{day}.md"},
                                {
                                    "kind": "preference-v1",
                                    "destination": "wiki/allowed/Preference.md",
                                },
                                {
                                    "kind": "observation-v1",
                                    "destination": "wiki/allowed/Observation.md",
                                },
                                {
                                    "kind": "project-v1",
                                    "destination": "dev/projects/Project.md",
                                },
                            ],
                        }
                    )
                )
            if request.param in ("daily", "span-daily"):
                (vault / "dev/daily").mkdir(parents=True)
                day = datetime.now(UTC).date().isoformat()
                policy.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "purpose": "evidenced-memory",
                            "mode": "work-plan",
                            "targets": [
                                {"kind": "daily", "destination": f"dev/daily/{day}.md"}
                            ],
                        }
                    )
                )
            automatic = AutomaticCapturePolicy(
                policy, sha256(policy.read_bytes()).hexdigest()
            )
        native_access = NativeAccess(
            f"http://127.0.0.1:{runtime.client.port}",
            runtime.client.authorization,
            profile,
            sha256(profile.read_bytes()).hexdigest(),
            (runtime.project,),
            actor_id="synthetic-agent",
        )
        if getattr(request, "param", None) in (
            "proof-all",
            "span-proof-all",
            "candidate226-span-proof",
        ):
            handler = runtime.directory / "operator-check"
            template = (
                "Synthetic probe succeeds. Environment: fixture. Version: 1. "
                "Observed: {date}. Verified: {date}."
            )
            probe = runtime.directory / "probe-input"
            probe.write_text("synthetic-ready")
            probe.chmod(0o600)
            handler.write_text(
                "#!/bin/sh\ntest \"$(cat '"
                + str(probe)
                + "')\" = synthetic-ready || exit 7\nprintf '%s' '"
                + template.replace("{date}", datetime.now(UTC).date().isoformat())
                + "'"
            )
            handler.chmod(0o700)
            native_access = replace(
                native_access,
                tool_proof_rules=(
                    TrustedToolRule(
                        handler,
                        sha256(handler.read_bytes()).hexdigest(),
                        template,
                        "Synthetic probe succeeds.",
                        "fixture",
                        "1",
                        "verified",
                    ),
                ),
            )
        if getattr(request, "param", None) in (
            "span",
            "span-automatic",
            "span-daily",
            "span-proof-all",
            "candidate226-span-proof",
        ):
            config_path = runtime.directory / "config/opencode.json"
            config = json.loads(config_path.read_text())
            config["compaction"] = {"auto": True, "background": False}
            config["providers"]["synthetic"]["settings"]["compaction"] = {
                "type": "summary"
            }
            installed = runtime.project / "gate-plugin/index.js"
            installed.chmod(0o600)
            manifest = runtime.project / "gate-plugin/package.json"
            manifest.chmod(0o600)
            config_path.write_text(json.dumps(config))
            runtime.api("/api/location/reload", {}, deadline=Deadline.after(15))
            native_access = replace(
                native_access,
                compaction_config=config_path,
                compaction_config_revision=sha256(config_path.read_bytes()).hexdigest(),
                compaction_plugin_revisions=(
                    (installed, sha256(installed.read_bytes()).hexdigest()),
                    (manifest, sha256(manifest.read_bytes()).hexdigest()),
                ),
            )
        native_access = candidate_access(runtime, native_access)
        assert native_access.runtime_profile is not None
        profiles.callback(native_access.runtime_profile.close)
        read = ReadAccess(
            vault,
            "verified-work",
            native_access.routing_profile,
            lexical_roots=("wiki/allowed", "dev/projects", "dev/daily")
            if getattr(request, "param", None)
            in ("proof-all", "span-proof-all", "candidate226-span-proof")
            else ("wiki/allowed",),
        )
        if getattr(request, "param", None) == "reviewed-topic":
            (vault / "AGENTS.md").write_text(
                "---\nowner: human\n---\n# Fictional human safeguards\n"
            )
            (vault / "wiki/concepts").mkdir()
            (vault / "wiki/allowed/Project context.md").write_text(
                "# Project context\n"
            )
            read = replace(
                read,
                routers=(
                    Router(
                        NoteRef("wiki/allowed/Project context.md"), "subject", "fixture"
                    ),
                ),
                lexical_roots=("wiki/concepts",),
            )

        def select_read(origin: NativeOrigin) -> ReadAccess:
            assert origin.location == str(runtime.project)
            assert origin.actor_id == "synthetic-agent"
            return read

        activation = runtime.directory / "independent-activation"
        activation.write_bytes(b"approved")
        activation.chmod(0o600)

        def deployment_activation() -> None:
            """Fixture host checks current activation; denial is a commit veto."""
            if activation.read_bytes() != b"approved":
                raise CaptureDenied("Independent activation revoked")

        peer_context = (
            official_client_peer(runtime, native_access)
            if getattr(request, "param", None) == "client"
            else nullcontext(None)
        )
        with (
            peer_context as peer,
            CaptureService(
                CaptureAuthority(
                    vault,
                    daily_directory="dev/daily"
                    if getattr(request, "param", None)
                    in (
                        "daily",
                        "span-daily",
                        "proof-all",
                        "span-proof-all",
                        "candidate226-span-proof",
                    )
                    else None,
                    publication_destinations=("dev/projects/Project.md",)
                    if getattr(request, "param", None)
                    in ("proof-all", "span-proof-all", "candidate226-span-proof")
                    else (),
                ),
                read,
                native_access,
                state_directory=state,
                control_directory=control,
                select_read=select_read,
                max_inputs=getattr(request, "param", 256)
                if isinstance(getattr(request, "param", 256), int)
                else 256,
                automatic_policy=automatic,
                client_policy=peer.policy if peer is not None else None,
                application_check=deployment_activation
                if getattr(request, "param", None) == "deployment-activation"
                else None,
            ) as owner,
        ):
            if peer is not None:
                CLIENT_PEERS[owner] = peer
            try:
                yield runtime, owner
            finally:
                CLIENT_PEERS.pop(owner, None)


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_private_capability_is_not_host_admin_or_proposal(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    path = runtime.directory / "client-bootstrap/client-ingress.json"
    descriptor = json.loads(path.read_text())["data"]
    assert set(descriptor) == {
        "version",
        "purpose",
        "endpoint",
        "client_token",
        "family",
        "family_revision",
    }
    assert descriptor["version"] == 2
    assert descriptor["purpose"] == "native-digest-delivery"
    assert path.stat().st_mode & 0o777 == 0o600
    token = descriptor["client_token"]
    for endpoint, body in (
        ("/control", {"command": "pause-all", "context": None}),
        ("/host", {"command": "observe", "session_id": "forged"}),
        (
            "/proposal",
            {"source": "forged", "destination": "wiki/allowed/X.md", "content": "x"},
        ),
    ):
        assert request(owner, endpoint, body, token)[0] == 403
    code, registered = request(owner, "/client", {"command": "register"}, token)
    assert code == 200 and isinstance(registered, dict)
    assert registered["status"] == "registered"
    assert request(owner, "/client", {"command": "register"}, token)[0] == 403
    assert (
        request(owner, "/client", {"command": "pause-all", "context": None}, token)[0]
        == 403
    )


def test_rejected_cold_service_startup_keeps_profile_caller_owned_until_finally(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    """Observe caller cleanup of a real rejected startup without closing another owner.

    service supplies a live independent owner. Return None; cold/native/filesystem
    errors propagate. Genuine config drift rejects startup; public profile.close
    releases only the newly issued profile. OS descriptor metadata, not private FD
    fields or destructor cleanup, witnesses ownership and release.
    """
    runtime, owner = service
    original = owner.native.access.runtime_profile
    assert original is not None
    executable = original.executable.stat()

    def held_executable_fds() -> dict[int, tuple[int, int]]:
        """Return this process's actual matching dev/inode FDs; I/O errors propagate."""
        held: dict[int, tuple[int, int]] = {}
        with os.scandir("/proc/self/fd") as entries:
            for entry in entries:
                try:
                    actual = os.stat(entry.path)
                except FileNotFoundError:
                    continue
                identity = (actual.st_dev, actual.st_ino)
                if identity == (executable.st_dev, executable.st_ino):
                    held[int(entry.name)] = identity
        return held

    baseline = held_executable_fds()
    assert baseline
    family = original.family_revision
    plugin = Path(__file__).parent.parent / "worker-gate/capture-authority-plugin.mjs"
    with start_runtime(
        plugin_source=plugin,
        plugin_options={"operation": "memory_propose", "originRegistry": True},
    ) as second:
        with ExitStack() as profiles:
            work = second.directory / "caller-owned-work-profile.json"
            work.write_text('{"synthetic":"independently-selected"}')
            work.chmod(0o600)
            access = candidate_access(
                second,
                NativeAccess(
                    f"http://127.0.0.1:{second.client.port}",
                    second.client.authorization,
                    work,
                    sha256(work.read_bytes()).hexdigest(),
                    (second.project,),
                    actor_id="synthetic-agent",
                ),
            )
            issued = access.runtime_profile
            assert issued is not None and issued is not original
            profiles.callback(issued.close)
            after_issue = held_executable_fds()
            assert baseline.items() <= after_issue.items()
            assert len(after_issue) == len(baseline) + 1
            assert issued.server_pid != original.server_pid
            assert (
                Path(f"/proc/{issued.server_pid}/exe").stat().st_ino
                == executable.st_ino
            )
            vault = second.directory / "rejected-startup-vault"
            vault.mkdir(mode=0o700)
            state, control = (
                second.directory / "rejected-state",
                second.directory / "rejected-control",
            )
            read = ReadAccess(
                vault,
                "verified-work",
                access.routing_profile,
                lexical_roots=("wiki/allowed",),
            )

            def reject_read(origin: NativeOrigin) -> ReadAccess:
                """Rejected startup must not select memory data; raise test failure."""
                pytest.fail("Drifted startup selected a memory reader")

            issued.configuration.write_bytes(issued.configuration.read_bytes() + b"\n ")
            with pytest.raises(
                CaptureDenied, match="artifact/source/configuration changed"
            ):
                with CaptureService(
                    CaptureAuthority(vault),
                    read,
                    access,
                    state_directory=state,
                    control_directory=control,
                    select_read=reject_read,
                ):
                    pytest.fail("Drifted cold profile admitted service startup")
            assert held_executable_fds() == after_issue
            with pytest.raises(
                CaptureDenied, match="Cold-issued current runtime profile"
            ):
                _ = issued.family_revision
            assert not state.exists() and not control.exists()
            assert second.provider.receipts == []
        assert held_executable_fds() == baseline
    assert original.family_revision == family
    context = owner.observe(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    assert owner.status(context, Deadline.after(15))["capture"] is False
    assert held_executable_fds() == baseline


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_token_copy_in_another_process_fails_kernel_peer_binding(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, _owner = service
    descriptor = json.loads(
        (runtime.directory / "client-bootstrap/client-ingress.json").read_text()
    )["data"]
    path = str(descriptor["endpoint"]).removeprefix("unix:")
    with warnings.catch_warnings(action="ignore", category=DeprecationWarning):
        pid = os.fork()
    if pid == 0:
        try:
            with closing(http.client.HTTPConnection("localhost", timeout=5)) as client:
                peer = socket.socket(socket.AF_UNIX)
                peer.settimeout(5)
                peer.connect(path)
                client.sock = peer
                client.request(
                    "POST",
                    "/client",
                    '{"command":"register"}',
                    {"Authorization": "Bearer " + descriptor["client_token"]},
                )
                response = client.getresponse()
                denied = response.status == 403
                response.read()
            os._exit(0 if denied else 1)
        except (OSError, ValueError):
            os._exit(2)
    _child, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_ordered_invalidation_fences_exact_prepared_transaction(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    token = json.loads(
        (runtime.directory / "client-bootstrap/client-ingress.json").read_text()
    )["data"]["client_token"]
    _, registration = request(owner, "/client", {"command": "register"}, token)
    assert isinstance(registration, dict)
    instance = registration["instance"]
    root_id = text_field(runtime.create_root("plan"), "id")
    note = owner.read.vault / "wiki/allowed/Uncertain.md"
    note.write_text(
        "---\ntitle: Fictional\ntype: concept\ntags: [technical-observation]\n"
        "sources: []\nconfirmation: provisional\n---\n# Fictional\n"
    )

    def command(
        name: str, sequence: int, generation: int, **extra: object
    ) -> tuple[int, object]:
        return request(
            owner,
            "/client",
            {
                "command": name,
                "instance": instance,
                "sequence": sequence,
                "generation": generation,
                **extra,
            },
            token,
        )

    code, bound = command("bind", 1, 0, session_id=root_id)
    assert code == 200 and isinstance(bound, dict) and bound["generation"] == 1
    code, prepared = command("prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict) and prepared["status"] == "ready"
    assert not (runtime.directory / "service-state/review-delivery.json").exists()
    assert command("invalidate", 3, 1) == (
        200,
        {"status": "effective", "generation": 2, "sequence": 3},
    )
    observed = {
        "frameId": 1,
        "root": root_id,
        "session": root_id,
        "generation": 1,
        "summary": prepared["summary"],
    }
    assert (
        command(
            "delivered",
            4,
            1,
            transaction=prepared["transaction"],
            delivered_at=datetime.now(UTC).isoformat(),
            observation=observed,
        )[0]
        == 403
    )
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


def client_command(
    owner: CaptureService,
    token: str,
    instance: str,
    command: str,
    sequence: int,
    generation: int,
    **extra: object,
) -> tuple[int, object]:
    """Send a closed command to the public private-client ingress seam."""
    return request(
        owner,
        "/client",
        {
            "command": command,
            "instance": instance,
            "sequence": sequence,
            "generation": generation,
            **extra,
        },
        token,
    )


@pytest.fixture
def client_selection(
    service: tuple[WorkerRuntime, CaptureService],
) -> tuple[str, str, str]:
    """Register synthetic operator-attested client and select a real grantless root."""
    runtime, owner = service
    token = json.loads(
        (runtime.directory / "client-bootstrap/client-ingress.json").read_text()
    )["data"]["client_token"]
    code, registration = request(owner, "/client", {"command": "register"}, token)
    assert code == 200 and isinstance(registration, dict)
    instance = str(registration["instance"])
    root_id = text_field(runtime.create_root("plan"), "id")
    note = owner.read.vault / "wiki/allowed/Uncertain.md"
    note.write_text(
        "---\ntitle: Fictional\ntype: concept\ntags: [technical-observation]\n"
        "sources: []\nconfirmation: provisional\n---\n# Fictional\n"
    )
    assert (
        client_command(owner, token, instance, "bind", 1, 0, session_id=root_id)[0]
        == 200
    )
    return token, instance, root_id


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_replaces_live_instance_and_requires_fresh_grantless_bind(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, old_instance, root_id = client_selection
    code, old_prepared = client_command(owner, token, old_instance, "prepare", 2, 1)
    assert code == 200 and isinstance(old_prepared, dict)
    assert request(owner, "/client", {"command": "register"}, token)[0] == 403
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert code == 200 and isinstance(recovered, dict)
    assert set(recovered) == {
        "status",
        "instance",
        "sequence",
        "generation",
        "lifetime_ms",
    }
    assert recovered["status"] == "recovered"
    assert recovered["sequence"] == 0 and recovered["generation"] == 0
    assert recovered["lifetime_ms"] == 300000
    fresh = str(recovered["instance"])
    assert fresh and fresh != old_instance
    assert client_command(owner, token, fresh, "prepare", 1, 0)[0] == 403
    assert client_command(owner, token, old_instance, "prepare", 3, 1)[0] == 403
    assert client_command(owner, token, old_instance, "disconnect", 3, 1)[0] == 403
    assert (
        client_command(owner, token, fresh, "bind", 2, 0, session_id=root_id)[0] == 200
    )
    code, state = client_command(owner, token, fresh, "read-state", 3, 1)
    assert code == 200 and isinstance(state, dict) and state["capture"] is False
    code, prepared = client_command(owner, token, fresh, "prepare", 4, 1)
    assert code == 200 and isinstance(prepared, dict) and prepared["status"] == "ready"
    assert prepared["transaction"] != old_prepared["transaction"]
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize("failure", ["retirement", "guard-and-retirement"])
def test_client_recover_failure_leaves_old_instance_fenced(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    failure: str,
) -> None:
    runtime, owner = service
    token, old_instance, _root_id = client_selection
    assert client_command(owner, token, old_instance, "prepare", 2, 1)[0] == 200
    lock = runtime.directory / "service-state/review.lock"
    lock.chmod(0o644)
    source = runtime.directory / "client-bootstrap/entry.mjs"
    original_source = source.read_bytes()
    if failure == "guard-and-retirement":
        source.write_text("// Changed synthetic source\n")
    assert request(owner, "/client", {"command": "recover"}, token) == (
        403,
        {"status": "denied"},
    )
    lock.chmod(0o600)
    source.write_bytes(original_source)
    assert client_command(owner, token, old_instance, "read-state", 3, 1)[0] == 403
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert (
        code == 200
        and isinstance(recovered, dict)
        and recovered["status"] == "recovered"
    )
    assert recovered["instance"] != old_instance
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize(
    "field",
    [
        "instance",
        "sequence",
        "generation",
        "session_id",
        "pid",
        "uncertain",
        "scope",
        "nonce",
        "observation",
    ],
)
def test_client_recover_extra_envelope_cannot_retire_selected_instance(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    field: str,
) -> None:
    runtime, owner = service
    token, instance, _root_id = client_selection
    assert (
        request(owner, "/client", {"command": "recover", field: "claimed"}, token)[0]
        == 403
    )
    code, state = client_command(owner, token, instance, "read-state", 2, 1)
    assert code == 200 and isinstance(state, dict) and state["capture"] is False
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_wrong_capability_or_transport_leaves_instance_intact(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, instance, _root_id = client_selection
    admin = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    for wrong in (
        "forged",
        admin["host_token"],
        admin["control_token"],
        admin["proposal_token"],
    ):
        assert request(owner, "/client", {"command": "recover"}, wrong)[0] == 403
    for path in ("/host", "/control", "/proposal"):
        assert request(owner, path, {"command": "recover"}, token)[0] == 403
    with closing(
        http.client.HTTPConnection(
            "127.0.0.1", int(owner.endpoint.rsplit(":", 1)[1]), timeout=5
        )
    ) as client:
        client.request(
            "POST",
            "/client",
            '{"command":"recover"}',
            {"Authorization": "Bearer " + token},
        )
        response = client.getresponse()
        assert response.status == 403
        response.read()
    assert client_command(owner, token, instance, "read-state", 2, 1)[0] == 200


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_other_peer_pid_cannot_retire_the_owner(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, instance, _root_id = client_selection
    descriptor = json.loads(
        (runtime.directory / "client-bootstrap/client-ingress.json").read_text()
    )["data"]
    path = str(descriptor["endpoint"]).removeprefix("unix:")
    with warnings.catch_warnings(action="ignore", category=DeprecationWarning):
        pid = os.fork()
    if pid == 0:
        try:
            with closing(http.client.HTTPConnection("localhost", timeout=5)) as client:
                peer = socket.socket(socket.AF_UNIX)
                peer.settimeout(5)
                peer.connect(path)
                client.sock = peer
                client.request(
                    "POST",
                    "/client",
                    '{"command":"recover"}',
                    {"Authorization": "Bearer " + token},
                )
                response = client.getresponse()
                denied = response.status == 403
                response.read()
            os._exit(0 if denied else 1)
        except (OSError, ValueError):
            os._exit(2)
    _child, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    assert client_command(owner, token, instance, "read-state", 2, 1)[0] == 200


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize(
    "attack",
    [
        "source",
        "source-mode",
        "source-link",
        "config",
        "descriptor",
        "directory-mode",
        "socket-mode",
        "socket-link",
    ],
)
def test_client_recover_current_private_lifetime_denials_never_ack(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    attack: str,
) -> None:
    runtime, owner = service
    token, _instance, _root_id = client_selection
    directory = runtime.directory / "client-bootstrap"
    source = directory / "entry.mjs"
    endpoint = next(directory.glob("client-*.sock"))
    if attack == "source":
        source.write_text("// changed\n")
    elif attack == "source-mode":
        source.chmod(0o644)
    elif attack == "source-link":
        os.link(source, directory / "linked-source")
    elif attack == "config":
        (directory / "policy.json").write_text("{}")
    elif attack == "descriptor":
        (directory / "client-ingress.json").write_text("{}")
    elif attack == "directory-mode":
        directory.chmod(0o755)
    elif attack == "socket-mode":
        endpoint.chmod(0o644)
    else:
        os.link(endpoint, directory / "linked-socket")
    assert request(owner, "/client", {"command": "recover"}, token) == (
        403,
        {"status": "denied"},
    )
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_and_register_share_budget_without_mutating_last_slot(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, instance, root_id = client_selection
    for index in range(1, 32):
        if index % 2:
            code, result = request(owner, "/client", {"command": "recover"}, token)
            assert (
                code == 200
                and isinstance(result, dict)
                and result["status"] == "recovered"
            )
        else:
            assert client_command(owner, token, instance, "disconnect", 1, 0)[0] == 200
            code, result = request(owner, "/client", {"command": "register"}, token)
            assert (
                code == 200
                and isinstance(result, dict)
                and result["status"] == "registered"
            )
        assert result["instance"] != instance
        instance = str(result["instance"])
    assert (
        client_command(owner, token, instance, "bind", 1, 0, session_id=root_id)[0]
        == 200
    )
    code, prepared = client_command(owner, token, instance, "prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict)
    assert request(owner, "/client", {"command": "recover"}, token)[0] == 403
    assert request(owner, "/client", {"command": "register"}, token)[0] == 403
    code, result = client_command(
        owner,
        token,
        instance,
        "delivered",
        3,
        1,
        transaction=prepared["transaction"],
        delivered_at=datetime.now(UTC).isoformat(),
        observation={
            "frameId": 1,
            "root": root_id,
            "session": root_id,
            "generation": 1,
            "summary": prepared["summary"],
        },
    )
    assert code == 200 and isinstance(result, dict) and result["status"] == "recorded"
    assert (runtime.directory / "service-state/review-delivery.json").is_file()


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize("loss", ["before-acceptance", "response-body"])
def test_client_recover_unknown_registration_outcome_is_immediately_unbound(
    service: tuple[WorkerRuntime, CaptureService],
    loss: str,
) -> None:
    runtime, owner = service
    token = json.loads(
        (runtime.directory / "client-bootstrap/client-ingress.json").read_text()
    )["data"]["client_token"]
    lose_client_transport(runtime, token, {"command": "register"}, loss=loss)
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert (
        code == 200
        and isinstance(recovered, dict)
        and recovered["status"] == "recovered"
    )
    fresh = str(recovered["instance"])
    assert client_command(owner, token, fresh, "read-state", 1, 0)[0] == 403
    assert client_command(owner, token, fresh, "prepare", 2, 0)[0] == 403
    root_id = text_field(runtime.create_root("plan"), "id")
    assert (
        client_command(owner, token, fresh, "bind", 3, 0, session_id=root_id)[0] == 200
    )
    code, state = client_command(owner, token, fresh, "read-state", 4, 1)
    assert code == 200 and isinstance(state, dict) and state["capture"] is False
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


def lose_client_transport(
    runtime: WorkerRuntime,
    token: str,
    body: dict[str, object],
    *,
    loss: str,
) -> None:
    """Lose real Unix request bytes or an authentic response body, never fake ACKs.

    runtime/token select the fixture's actual private peer. body is the fixed
    command; loss chooses malformed short input before acceptance or complete
    genuine headers with an unread response body. Socket/assertion errors propagate.
    Returns None, retaining no decoded instance/counter/receipt state.
    """
    endpoint = next((runtime.directory / "client-bootstrap").glob("client-*.sock"))
    selected = next(
        peer
        for peer in CLIENT_PEERS.values()
        if peer.policy.directory == runtime.directory / "client-bootstrap"
    )
    if loss == "response-body":
        original_sendall = socket.socket.sendall

        def truncate_authentic_response(
            sock: socket.socket,
            data: bytes | bytearray | memoryview,
            flags: int = 0,
        ) -> None:
            payload = bytes(data)
            if (
                sock.family == socket.AF_UNIX
                and sock.getsockname() == str(endpoint)
                and payload.startswith(b'{"status":')
                and payload.endswith(b"}")
            ):
                original_sendall(sock, payload[:-1], flags)
                sock.shutdown(socket.SHUT_WR)
            else:
                original_sendall(sock, data, flags)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(socket.socket, "sendall", truncate_authentic_response)
            code, observed = selected.request(
                "/client", body, token, loss="response-body"
            )
            assert code == 200, (
                f"Authentic successful response required (200), got {code}"
            )
            assert isinstance(observed, dict)
            status_line, headers = observed["status_line"], observed["headers"]
            assert (
                isinstance(status_line, str)
                and 0 < len(status_line.encode("latin1")) <= 4096
            )
            assert isinstance(headers, list) and 0 < len(headers) <= 64
            assert all(
                isinstance(line, str) and 0 < len(line.encode("latin1")) <= 4096
                for line in headers
            )
            assert headers[-1] == "\r\n"
            assert observed["incomplete"] is True
            assert observed["received_body_bytes"] == observed["content_length"] - 1
        return
    code, _ = selected.request("/client", body, token, loss="before-acceptance")
    assert code == 403
    # No instance/counter/receipt response state is retained. Actual selected peer
    # sent short input rejected before command acceptance; no proxy changed PID.


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_lost_registration_requires_authentic_success_before_partial_body(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    """A truncated actual403 is not evidence of lost successful registration.

    service supplies a real official selected peer. Return None; transport and
    unexpected assertion errors propagate. The wrong token reaches real ingress;
    no status or response body is fabricated.
    """
    runtime, owner = service
    with pytest.raises(AssertionError, match="200"):
        lose_client_transport(
            runtime, "wrong-token", {"command": "register"}, loss="response-body"
        )
    token = json.loads(
        (runtime.directory / "client-bootstrap/client-ingress.json").read_text()
    )["data"]["client_token"]
    code, registered = request(owner, "/client", {"command": "register"}, token)
    assert code == 200 and isinstance(registered, dict)
    assert registered["status"] == "registered"
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize("loss", ["before-acceptance", "response-body"])
def test_client_recover_unknown_delivered_outcome_preserves_cadence_and_retry(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    loss: str,
) -> None:
    runtime, owner = service
    token, old, root_id = client_selection
    code, prepared = client_command(owner, token, old, "prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict)
    event = {
        "frameId": 1,
        "root": root_id,
        "session": root_id,
        "generation": 1,
        "summary": prepared["summary"],
    }
    # Trusted synthetic host event tests backend acceptance only, not rendering.
    lose_client_transport(
        runtime,
        token,
        {
            "command": "delivered",
            "instance": old,
            "sequence": 3,
            "generation": 1,
            "transaction": prepared["transaction"],
            "delivered_at": datetime.now(UTC).isoformat(),
            "observation": event,
        },
        loss=loss,
    )
    cadence = runtime.directory / "service-state/review-delivery.json"
    before = cadence.read_bytes() if cadence.exists() else None
    assert (before is None) == (loss == "before-acceptance")
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert code == 200 and isinstance(recovered, dict)
    fresh = str(recovered["instance"])
    assert client_command(owner, token, old, "disconnect", 4, 1)[0] == 403
    assert (cadence.read_bytes() if cadence.exists() else None) == before
    assert (
        client_command(owner, token, fresh, "bind", 1, 0, session_id=root_id)[0] == 200
    )
    code, next_prepared = client_command(owner, token, fresh, "prepare", 2, 1)
    assert code == 200 and isinstance(next_prepared, dict)
    assert next_prepared["status"] == ("ready" if before is None else "unchanged")
    if before is None:
        assert next_prepared["transaction"] != prepared["transaction"]
        code, result = client_command(
            owner,
            token,
            fresh,
            "delivered",
            3,
            1,
            transaction=next_prepared["transaction"],
            delivered_at=datetime.now(UTC).isoformat(),
            observation={**event, "frameId": 2, "summary": next_prepared["summary"]},
        )
        assert (
            code == 200 and isinstance(result, dict) and result["status"] == "recorded"
        )
    else:
        assert cadence.read_bytes() == before


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize("loss", ["before-acceptance", "response-body"])
def test_client_recover_unknown_disconnect_outcome_fences_old_commands(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    loss: str,
) -> None:
    runtime, owner = service
    token, old, root_id = client_selection
    assert client_command(owner, token, old, "prepare", 2, 1)[0] == 200
    lose_client_transport(
        runtime,
        token,
        {"command": "disconnect", "instance": old, "sequence": 3, "generation": 1},
        loss=loss,
    )
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert code == 200 and isinstance(recovered, dict)
    for command in ("bind", "invalidate", "disconnect", "prepare", "read-state"):
        fields = {"session_id": root_id} if command == "bind" else {}
        assert client_command(owner, token, old, command, 4, 1, **fields)[0] == 403
    fresh = str(recovered["instance"])
    assert (
        client_command(owner, token, fresh, "bind", 1, 0, session_id=root_id)[0] == 200
    )
    code, result = client_command(owner, token, fresh, "prepare", 2, 1)
    assert code == 200 and isinstance(result, dict) and result["status"] == "ready"
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_lost_recovery_result_consumes_budget_and_fences_prior_slot(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, old, _root_id = client_selection
    lose_client_transport(runtime, token, {"command": "recover"}, loss="response-body")
    assert client_command(owner, token, old, "disconnect", 2, 1)[0] == 403
    # The unknown replacement also counts. No sequence is guessed for either slot.
    for _ in range(30):
        code, recovered = request(owner, "/client", {"command": "recover"}, token)
        assert (
            code == 200
            and isinstance(recovered, dict)
            and recovered["status"] == "recovered"
        )
    assert request(owner, "/client", {"command": "recover"}, token)[0] == 403
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_does_not_read_memory_before_fresh_current_policy_bind(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    token, old, root_id = client_selection
    original_open = Path.open

    def no_memory_open(
        path: Path,
        mode: str = "r",
        buffering: int = -1,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
    ) -> object:
        if path.is_relative_to(owner.read.vault):
            raise AssertionError("Memory read before current fresh bind")
        return original_open(path, mode, buffering, encoding, errors, newline)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", no_memory_open)
        code, recovered = request(owner, "/client", {"command": "recover"}, token)
        assert code == 200 and isinstance(recovered, dict)
        fresh = str(recovered["instance"])
        assert client_command(owner, token, fresh, "read-state", 1, 0)[0] == 403
        assert client_command(owner, token, fresh, "prepare", 2, 0)[0] == 403
        personal = replace(owner.read, context="personal")
        patch.setattr(owner, "_select_read", lambda _origin: personal)
        assert (
            client_command(owner, token, fresh, "bind", 3, 0, session_id=root_id)[0]
            == 403
        )
        assert client_command(owner, token, fresh, "prepare", 4, 1)[0] == 403
        assert client_command(owner, token, old, "read-state", 2, 1)[0] == 403
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_preserves_independent_host_capture_registration(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    _runtime, owner = service
    token, _old, root_id = client_selection
    host_context = owner.observe(root_id, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        host_context,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    assert owner.status(host_context, Deadline.after(15))["capture"] is True
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert code == 200 and isinstance(recovered, dict)
    assert owner.status(host_context, Deadline.after(15))["capture"] is True
    assert owner.checkpoint(host_context, Deadline.after(15)) is None


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_expired_own_instance_uses_fresh_lease_not_cached_counters(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _runtime, owner = service
    token, old, root_id = client_selection
    future = time.monotonic() + 301
    monkeypatch.setattr("work_memory_runtime.capture_service.monotonic", lambda: future)
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert (
        code == 200
        and isinstance(recovered, dict)
        and recovered["lifetime_ms"] == 300000
    )
    assert client_command(owner, token, old, "disconnect", 2, 1)[0] == 403
    assert (
        client_command(
            owner, token, str(recovered["instance"]), "bind", 1, 0, session_id=root_id
        )[0]
        == 200
    )


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize("first", ["delivered", "recover"])
def test_client_recover_and_inflight_delivery_share_effective_control_order(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    first: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    token, old, root_id = client_selection
    code, prepared = client_command(owner, token, old, "prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict)
    entered, release, control_started, control_done = Event(), Event(), Event(), Event()
    cadence_root = runtime.directory / "service-state"
    original_fsync, original_lstat = os.fsync, Path.lstat
    results: dict[str, tuple[int, object]] = {}
    errors: list[BaseException] = []

    def hold_cadence_sync(fd: int) -> None:
        path = Path(os.readlink(f"/proc/self/fd/{fd}"))
        if path.parent == cadence_root and path.name.startswith(".digest-"):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("Bounded cadence barrier")
        original_fsync(fd)

    def hold_preparation_lock(path: Path) -> os.stat_result:
        if path == cadence_root / "review.lock":
            entered.set()
            if not release.wait(5):
                raise TimeoutError("Bounded retirement barrier")
        return original_lstat(path)

    if first == "delivered":
        monkeypatch.setattr(os, "fsync", hold_cadence_sync)
    else:
        monkeypatch.setattr(Path, "lstat", hold_preparation_lock)

    def delivered() -> None:
        try:
            results["delivered"] = client_command(
                owner,
                token,
                old,
                "delivered",
                3,
                1,
                transaction=prepared["transaction"],
                delivered_at=datetime.now(UTC).isoformat(),
                observation={
                    "frameId": 1,
                    "root": root_id,
                    "session": root_id,
                    "generation": 1,
                    "summary": prepared["summary"],
                },
            )
        except BaseException as error:
            errors.append(error)

    def recover() -> None:
        try:
            results["recover"] = request(
                owner, "/client", {"command": "recover"}, token
            )
        except BaseException as error:
            errors.append(error)

    def control() -> None:
        control_started.set()
        try:
            owner.control(owner.control_capability, "pause-all")
        except BaseException as error:
            errors.append(error)
        finally:
            control_done.set()

    first_thread = Thread(target=delivered if first == "delivered" else recover)
    second_thread = Thread(target=recover if first == "delivered" else delivered)
    control_thread = Thread(target=control)
    first_thread.start()
    try:
        assert entered.wait(5)
        second_thread.start()
        control_thread.start()
        assert control_started.wait(5)
        assert not control_done.wait(0.1)
        assert second_thread.is_alive()
    finally:
        release.set()
        first_thread.join(timeout=10)
        if second_thread.ident is not None:
            second_thread.join(timeout=10)
        if control_thread.ident is not None:
            control_thread.join(timeout=10)
    assert not errors
    assert (
        not first_thread.is_alive()
        and not second_thread.is_alive()
        and not control_thread.is_alive()
    )
    assert results["recover"][0] == 200
    if first == "delivered":
        assert results["delivered"] == (
            200,
            {"status": "recorded", "generation": 1, "sequence": 3},
        )
        assert (cadence_root / "review-delivery.json").is_file()
    else:
        assert results["delivered"][0] == 403
        assert not (cadence_root / "review-delivery.json").exists()
    assert (
        owner.status(owner.observe(root_id, Deadline.after(15)), Deadline.after(15))[
            "paused"
        ]
        is True
    )


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recover_owner_guard_failure_fences_old_slot_before_restoration(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, old, _root_id = client_selection
    assert client_command(owner, token, old, "prepare", 2, 1)[0] == 200
    service_lock = runtime.directory / "service-control/service.lock"
    service_lock.chmod(0o644)
    # Direct public Unix ingress: owner.endpoint intentionally rejects while the
    # host guard is unsafe, and is not part of client-purpose authentication.
    assert CLIENT_PEERS[owner].request("/client", {"command": "recover"}, token) == (
        403,
        {"status": "denied"},
    )
    service_lock.chmod(0o600)
    assert client_command(owner, token, old, "read-state", 3, 1)[0] == 403
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert code == 200 and isinstance(recovered, dict) and recovered["instance"] != old


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_read_state_selects_once_per_command_and_rechecks_revocation(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A peer status read uses one fresh read selection and sees the next denial."""
    _, owner = service
    token, instance, _ = client_selection
    select_read = owner._select_read
    allowed = True
    calls = 0

    def select(origin: NativeOrigin) -> ReadAccess:
        nonlocal calls
        calls += 1
        return (
            select_read(origin) if allowed else ReadAccess(owner.read.vault, "personal")
        )

    monkeypatch.setattr(owner, "_select_read", select)
    assert client_command(owner, token, instance, "read-state", 2, 1)[0] == 200
    assert calls == 1
    allowed = False
    assert client_command(owner, token, instance, "read-state", 3, 1)[0] == 403
    assert calls == 2


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_read_state_reports_same_birth_writer_capture_without_reader_grant(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    _runtime, owner = service
    token, instance, root_id = client_selection
    writer = owner.observe(root_id, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        writer,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    assert owner.status(writer, Deadline.after(15))["capture"] is True
    assert (
        client_command(owner, token, instance, "bind", 2, 1, session_id=root_id)[0]
        == 200
    )
    code, state = client_command(owner, token, instance, "read-state", 3, 2)
    assert code == 200 and isinstance(state, dict) and state["capture"] is True
    assert state["paused"] is False
    reader = owner.observe(root_id, Deadline.after(15))
    assert owner.status(reader, Deadline.after(15))["capture"] is True
    with pytest.raises(CaptureDenied):
        owner.checkpoint(reader, Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.apply(reader, "unadmitted-job")
    assert client_command(owner, token, instance, "checkpoint", 4, 2)[0] == 403
    assert client_command(owner, token, instance, "off", 4, 2)[0] == 403
    with pytest.raises(CaptureDenied):
        owner.control(HostControl(), "pause-all")
    assert owner.status(writer, Deadline.after(15))["capture"] is True


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "off",
        "pause-all",
        "revoke",
        "binding-invalid",
        "reload-policy",
        "role",
        "move",
        "actor",
        "import",
        "fork",
        "foreign-root",
        "foreign-scope",
        "read-denied",
        "routing-denied",
    ],
)
def test_client_reported_capture_requires_current_exact_native_controller_binding(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    change: str,
) -> None:
    runtime, owner = service
    token, instance, root_id = client_selection
    deadline = Deadline.after(15)
    writer = owner.observe(root_id, deadline)
    if change == "foreign-scope":
        anonymous = owner.authority.register_scope(
            str(runtime.project), mode="work-plan"
        )
        owner.authority.register_grant(
            MemoryCaptureGrant(anonymous, ("wiki/allowed/Result.md",))
        )
        owner.authority.set_capture(anonymous, True)
    else:
        owner.enable(
            owner.control_capability,
            writer,
            destinations=("wiki/allowed/Result.md",),
            mode="work-plan",
            deadline=deadline,
        )
        assert owner.status(writer, deadline)["capture"] is True
    selected_id = root_id
    if change in ("off", "pause-all", "revoke", "binding-invalid", "reload-policy"):
        owner.control(owner.control_capability, change, context=writer)
    elif change == "role":
        runtime.api(
            f"/api/session/{root_id}/agent", {"agent": "build"}, deadline=deadline
        )
        while True:
            try:
                owner.status(writer, deadline)
            except CaptureDenied:
                break
            time.sleep(min(0.02, deadline.remaining()))
    elif change == "move":
        moved = runtime.project / "new-project"
        moved.mkdir()
        runtime.api(
            f"/api/session/{root_id}/move", {"directory": str(moved)}, deadline=deadline
        )
        while True:
            actual = runtime.api(f"/api/session/{root_id}", deadline=deadline)
            assert isinstance(actual, dict)
            if actual.get("location") == {"directory": str(moved)}:
                break
            time.sleep(min(0.02, deadline.remaining()))

        def approved_moved_reader(origin: NativeOrigin) -> ReadAccess:
            assert (
                origin.location == str(moved) and origin.actor_id == "synthetic-agent"
            )
            return owner.read

        owner._select_read = approved_moved_reader
    elif change == "actor":
        notes_before = {
            path.relative_to(owner.read.vault): path.read_bytes()
            for path in owner.read.vault.rglob("*")
            if path.is_file()
        }
        sessions_before = {
            text_field(row, "id")
            for row in object_list(runtime.api("/api/session", deadline=deadline))
        }
        requests_before = len(runtime.provider.receipts)
        cadence = runtime.directory / "service-state/review-delivery.json"
        assert not cadence.exists()
        owner.native.access = replace(
            owner.native.access, actor_id="different-trusted-actor"
        )
        actor_reads: list[NativeOrigin] = []

        def approved_actor_reader(origin: NativeOrigin) -> ReadAccess:
            actor_reads.append(origin)
            assert origin.location == str(runtime.project)
            assert origin.actor_id == "different-trusted-actor"
            return owner.read

        owner._select_read = approved_actor_reader
        # Human-approved target expectation: actor drift invalidates the cold
        # binding before even grantless read/prepare. Do not repair that profile.
        for command, sequence, generation, extra in (
            ("bind", 2, 1, {"session_id": root_id}),
            ("read-state", 3, 2, {}),
            ("prepare", 4, 2, {}),
        ):
            assert client_command(
                owner, token, instance, command, sequence, generation, **extra
            ) == (403, {"status": "denied"})
        with pytest.raises(CaptureDenied, match="profile|selection"):
            owner.native.observe_root(root_id, deadline)
        with pytest.raises(CaptureDenied, match="profile|selection"):
            owner.observe(root_id, deadline)
        with pytest.raises(CaptureDenied, match="profile|selection"):
            owner.checkpoint(writer, deadline)
        with pytest.raises(CaptureDenied, match="profile|selection"):
            owner.apply(writer, "unadmitted-job")
        assert actor_reads == []
        assert len(runtime.provider.receipts) == requests_before
        assert {
            text_field(row, "id")
            for row in object_list(runtime.api("/api/session", deadline=deadline))
        } == sessions_before
        assert not cadence.exists()
        assert {
            path.relative_to(owner.read.vault): path.read_bytes()
            for path in owner.read.vault.rglob("*")
            if path.is_file()
        } == notes_before
        return
    elif change == "import":
        exported = runtime.api(
            f"/api/experimental/session/{root_id}/export", deadline=deadline
        )
        runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
        runtime.api("/api/experimental/session/import", exported, deadline=deadline)
    elif change == "fork":
        completed(runtime, root_id, "Synthetic original fork boundary")
        forked = runtime.api(f"/api/session/{root_id}/fork", {}, deadline=deadline)
        assert isinstance(forked, dict)
        selected_id = text_field(forked, "id")
    elif change == "foreign-root":
        selected_id = text_field(runtime.create_root("plan"), "id")
    elif change in ("read-denied", "routing-denied"):
        denied = (
            replace(owner.read, context="personal")
            if change == "read-denied"
            else replace(owner.read, routing_profile="unapproved")
        )
        owner._select_read = lambda _origin: denied
        assert client_command(owner, token, instance, "read-state", 2, 1)[0] == 403
        return
    assert (
        client_command(owner, token, instance, "bind", 2, 1, session_id=selected_id)[0]
        == 200
    )
    code, state = client_command(owner, token, instance, "read-state", 3, 2)
    assert code == 200 and isinstance(state, dict) and state["capture"] is False
    assert state["paused"] == (change == "pause-all")
    reader = owner.observe(selected_id, deadline)
    with pytest.raises(CaptureDenied):
        owner.checkpoint(reader, deadline)
    with pytest.raises(CaptureDenied):
        owner.apply(reader, "unadmitted-job")
    code, prepared = client_command(owner, token, instance, "prepare", 4, 2)
    assert code == 200 and isinstance(prepared, dict) and prepared["status"] == "ready"


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_recovery_reports_active_writer_but_transfers_no_write_authority(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    _runtime, owner = service
    token, old, root_id = client_selection
    writer = owner.observe(root_id, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        writer,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    code, recovered = request(owner, "/client", {"command": "recover"}, token)
    assert code == 200 and isinstance(recovered, dict)
    fresh = str(recovered["instance"])
    assert client_command(owner, token, old, "read-state", 2, 1)[0] == 403
    assert (
        client_command(owner, token, fresh, "bind", 1, 0, session_id=root_id)[0] == 200
    )
    code, state = client_command(owner, token, fresh, "read-state", 2, 1)
    assert code == 200 and isinstance(state, dict) and state["capture"] is True
    assert client_command(owner, token, fresh, "checkpoint", 3, 1)[0] == 403
    assert (
        client_command(owner, token, fresh, "apply", 3, 1, job_id="unadmitted")[0]
        == 403
    )
    assert client_command(owner, token, fresh, "pause-all", 3, 1)[0] == 403
    assert owner.status(writer, Deadline.after(15))["capture"] is True


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_historical_write_records_without_capture_grant(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, instance, root_id = client_selection
    code, state = client_command(owner, token, instance, "read-state", 2, 1)
    assert code == 200 and isinstance(state, dict) and state["capture"] is False
    assert state["delivery"] == "requires-observed-native-write"
    code, prepared = client_command(owner, token, instance, "prepare", 3, 1)
    assert code == 200 and isinstance(prepared, dict) and prepared["status"] == "ready"
    assert "[[wiki/allowed/Uncertain]]" in str(prepared["summary"])
    observed = {
        "frameId": 1,
        "root": root_id,
        "session": root_id,
        "generation": 1,
        "summary": prepared["summary"],
    }
    # Synthetic trusted-host declaration, NOT a renderer integration test.
    assert client_command(
        owner,
        token,
        instance,
        "delivered",
        4,
        1,
        transaction=prepared["transaction"],
        delivered_at=datetime.now(UTC).isoformat(),
        observation=observed,
    ) == (
        200,
        {"status": "recorded", "generation": 1, "sequence": 4},
    )
    assert (runtime.directory / "service-state/review-delivery.json").is_file()
    assert (
        client_command(
            owner,
            token,
            instance,
            "delivered",
            5,
            1,
            transaction=prepared["transaction"],
            delivered_at=datetime.now(UTC).isoformat(),
            observation=observed,
        )[0]
        == 403
    )
    code, unchanged = client_command(owner, token, instance, "prepare", 6, 1)
    assert (
        code == 200
        and isinstance(unchanged, dict)
        and unchanged["status"] == "unchanged"
    )


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize(
    "mutation",
    [
        "transaction",
        "text",
        "root",
        "session",
        "generation",
        "frame",
        "extra",
        "naive-time",
        "old-time",
        "future-time",
        "backlog",
        "scope",
        "read-denied",
        "expired",
        "source",
        "descriptor",
        "replaced-source",
        "reused-root",
    ],
)
def test_client_stale_forged_changed_transactions_never_record_cadence(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    mutation: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    token, instance, root_id = client_selection
    code, prepared = client_command(owner, token, instance, "prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict)
    observed: dict[str, object] = {
        "frameId": 1,
        "root": root_id,
        "session": root_id,
        "generation": 1,
        "summary": prepared["summary"],
    }
    transaction = prepared["transaction"]
    delivered_at = datetime.now(UTC).isoformat()
    if mutation == "transaction":
        transaction = "forged"
    elif mutation in ("text", "root", "session", "generation", "frame", "extra"):
        field = {"text": "summary", "frame": "frameId"}.get(mutation, mutation)
        observed[field] = {
            "text": str(prepared["summary"]) + " ",
            "generation": 0,
            "frame": True,
        }.get(mutation, "forged")
    elif mutation == "naive-time":
        delivered_at = "2026-11-07T12:00:00"
    elif mutation == "old-time":
        delivered_at = "2000-01-01T12:00:00+00:00"
    elif mutation == "future-time":
        delivered_at = "2099-01-01T12:00:00+00:00"
    elif mutation == "backlog":
        (owner.read.vault / "wiki/allowed/Uncertain.md").write_text(
            "# Changed backlog\n"
        )
    elif mutation in ("scope", "read-denied"):
        read = (
            replace(owner.read, lexical_roots=("wiki/other",))
            if mutation == "scope"
            else replace(owner.read, context="personal")
        )
        monkeypatch.setattr(owner, "_select_read", lambda _origin: read)
    elif mutation == "expired":
        now = time.monotonic()
        monkeypatch.setattr(
            "work_memory_runtime.capture_service.monotonic", lambda: now + 6
        )
    elif mutation == "source":
        (runtime.directory / "client-bootstrap/entry.mjs").write_text("// changed\n")
    elif mutation == "descriptor":
        (runtime.directory / "client-bootstrap/client-ingress.json").write_text("{}")
    elif mutation == "replaced-source":
        source = runtime.directory / "client-bootstrap/entry.mjs"
        raw = source.read_bytes()
        source.rename(source.parent / "saved-entry.mjs")
        source.write_bytes(raw)
        source.chmod(0o600)
    else:
        deadline = Deadline.after(15)
        exported = runtime.api(
            f"/api/experimental/session/{root_id}/export", deadline=deadline
        )
        runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
        runtime.api("/api/experimental/session/import", exported, deadline=deadline)
    code, response = client_command(
        owner,
        token,
        instance,
        "delivered",
        3,
        1,
        transaction=transaction,
        delivered_at=delivered_at,
        observation=observed,
    )
    assert code == 403 or (
        isinstance(response, dict) and response["status"] in ("rejected", "denied")
    )
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
@pytest.mark.parametrize("failed_fsync", [1, 2])
def test_client_cadence_fsync_failure_never_returns_recorded(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
    failed_fsync: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    token, instance, root_id = client_selection
    code, prepared = client_command(owner, token, instance, "prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict)
    original_fsync = os.fsync
    calls = 0
    cadence_root = runtime.directory / "service-state"

    def fail_selected_sync(fd: int) -> None:
        nonlocal calls
        target = Path(os.readlink(f"/proc/self/fd/{fd}"))
        if target != cadence_root and not (
            target.parent == cadence_root and target.name.startswith(".digest-")
        ):
            original_fsync(fd)
            return
        calls += 1
        if calls == failed_fsync:
            raise OSError("Synthetic cadence sync failure")
        original_fsync(fd)

    monkeypatch.setattr(os, "fsync", fail_selected_sync)
    observed = {
        "frameId": 1,
        "root": root_id,
        "session": root_id,
        "generation": 1,
        "summary": prepared["summary"],
    }
    code, result = client_command(
        owner,
        token,
        instance,
        "delivered",
        3,
        1,
        transaction=prepared["transaction"],
        delivered_at=datetime.now(UTC).isoformat(),
        observation=observed,
    )
    assert code == 200 and isinstance(result, dict) and result["status"] == "failed"
    assert calls == failed_fsync
    code, later = client_command(owner, token, instance, "prepare", 4, 1)
    assert code == 200 and isinstance(later, dict) and later["status"] == "invalid"


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_delayed_historical_write_does_not_require_continuous_visibility(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    _runtime, owner = service
    token, instance, root_id = client_selection
    code, prepared = client_command(owner, token, instance, "prepare", 2, 1)
    assert code == 200 and isinstance(prepared, dict)
    observed = {
        "frameId": 7,
        "root": root_id,
        "session": root_id,
        "generation": 1,
        "summary": prepared["summary"],
    }
    written_at = datetime.now(UTC).isoformat()
    # Completed event retained by the trusted client. No visibility field, current
    # framebuffer callback or render-control capability enters the backend.
    time.sleep(0.1)
    code, result = client_command(
        owner,
        token,
        instance,
        "delivered",
        3,
        1,
        transaction=prepared["transaction"],
        delivered_at=written_at,
        observation=observed,
    )
    assert code == 200 and isinstance(result, dict) and result["status"] == "recorded"


def test_unconfigured_client_has_no_descriptor_or_registration_authority(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    assert not (runtime.directory / "service-control/client-ingress.json").exists()
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    for token in (
        descriptor["host_token"],
        descriptor["control_token"],
        descriptor["proposal_token"],
        "forged",
    ):
        assert request(owner, "/client", {"command": "register"}, token)[0] == 403


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_order_replay_disconnect_and_old_instance_cannot_prepare(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, instance, _root = client_selection
    assert client_command(owner, token, instance, "prepare", 1, 1)[0] == 403
    assert client_command(owner, token, instance, "prepare", 3, 1)[0] == 403
    assert client_command(owner, token, instance, "prepare", 2, True)[0] == 403
    assert client_command(owner, token, instance, "prepare", 2, 1)[0] == 200
    assert client_command(owner, token, instance, "disconnect", 3, 1)[0] == 200
    code, registered = request(owner, "/client", {"command": "register"}, token)
    assert (
        code == 200
        and isinstance(registered, dict)
        and registered["instance"] != instance
    )
    assert client_command(owner, token, instance, "prepare", 1, 0)[0] == 403
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_worker_selector_is_not_actual_read_root(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    runtime, owner = service
    token, instance, _root = client_selection
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Synthetic worker input")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    worker = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    assert (
        client_command(
            owner, token, instance, "bind", 2, 1, session_id=worker.session_id
        )[0]
        == 403
    )
    assert client_command(owner, token, instance, "prepare", 3, 2)[0] == 403


@pytest.mark.parametrize("service", ["client"], indirect=True)
def test_client_reads_remain_grantless_while_capture_off_and_paused(
    service: tuple[WorkerRuntime, CaptureService],
    client_selection: tuple[str, str, str],
) -> None:
    _runtime, owner = service
    token, instance, root_id = client_selection
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        context,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    owner.control(owner.control_capability, "off", context=context)
    owner.control(owner.control_capability, "pause-all")
    code, state = client_command(owner, token, instance, "read-state", 2, 1)
    assert (
        code == 200
        and isinstance(state, dict)
        and not state["capture"]
        and state["paused"]
    )
    code, prepared = client_command(owner, token, instance, "prepare", 3, 1)
    assert code == 200 and isinstance(prepared, dict) and prepared["status"] == "ready"
    with pytest.raises(CaptureDenied):
        owner.checkpoint(context, Deadline.after(15))


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
def test_fixed_actual_future_directive_is_automatically_confirmed(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    directive = "For future code reviews, always use concise comments."
    (owner.read.vault / "AGENTS.md").write_text("# Fictional human safeguards\n")
    completed(runtime, root_id, directive)
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps(
            {
                analysis.session_id: owner.source_registration(
                    analysis, Deadline.after(15)
                )
            }
        )
    )
    plan = JobPlan(
        checkpoint.checkpoint_id,
        (
            PreferenceOperation(
                NoteRef("wiki/allowed/Preference.md"),
                PreferenceChange(
                    "fixed-pref",
                    "code-review",
                    "Use concise comments.",
                    TaskFacts(activity="code-review"),
                    (Evidence(directive),),
                    kind="explicit-durable",
                ),
            ),
        ),
    )
    runtime.scripts["fixed-proof-analysis"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/allowed/Preference.md",
            "content": canonical_job_payload(plan),
        },
    )
    owner.prompt_analysis(analysis, "fixed-proof-analysis", Deadline.after(15))
    wait_idle(runtime, analysis.session_id)
    result = owner.complete_analysis(analysis, Deadline.after(15))
    assert (
        result.status == "accepted"
        and result.job is not None
        and result.job.job_id is not None
    )
    applied = owner.apply(context, result.job.job_id)
    assert applied.status == "applied"
    assert applied.cursor == 1 and len(applied.files) == 1
    assert (
        sha256((owner.read.vault / applied.files[0].ref.path).read_bytes()).hexdigest()
        == applied.files[0].new_revision
    )
    saved = (owner.read.vault / "wiki/allowed/Preference.md").read_text()
    assert "confirmed" in saved and "provisional" not in saved


@pytest.mark.parametrize("service", ["candidate226"], indirect=True)
def test_candidate_client_policy_cannot_attest_python_or_service_as_full_tui(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    """Protected policy/source hashes do not substitute for actual compiled UI PID.

    service supplies real candidate host; actual Python and serve PIDs are negative
    selections only. Snapshot raises without client capability/delivery/cadence.
    """
    runtime, owner = service
    profile = owner.native.access.runtime_profile
    assert profile is not None
    directory = runtime.directory / "wrong-client-selection"
    directory.mkdir(mode=0o700)
    source = directory / "verifier.tsx"
    source.write_bytes(
        (
            Path(__file__).parent.parent / "background/capture-client/tui.tsx"
        ).read_bytes()
    )
    source.chmod(0o600)
    entry = directory / "entry.mjs"
    entry.write_text(
        "// Actual wrong-PID selection is a negative control, not UI proof.\n"
    )
    entry.chmod(0o600)
    manifest = directory / "package.json"
    manifest.write_text('{"type":"module","exports":{"./tui":"./entry.mjs"}}')
    manifest.chmod(0o600)
    cli = profile.configuration.parent / "cli.json"
    cli.write_text(json.dumps({"plugins": [str(directory)]}))
    cli.chmod(0o600)
    bootstrap = directory / "client-runtime-bootstrap.json"
    owner.jobs._atomic(
        bootstrap,
        {
            "version": 1,
            "purpose": "native-runtime-bootstrap",
            "app_version": CANDIDATE.version,
            "family": CANDIDATE.family,
            "family_revision": profile.family_revision,
            "loading": "official-embedded",
            "executable_path": str(profile.executable),
            "executable_sha256": CANDIDATE.sha256,
        },
    )
    config = directory / "policy.json"
    for pid in (os.getpid(), profile.server_pid):
        config.write_text(
            json.dumps(
                {
                    "version": 1,
                    "purpose": "native-digest-delivery",
                    "pid": pid,
                    "command_revision": sha256(
                        Path(f"/proc/{pid}/cmdline").read_bytes()
                    ).hexdigest(),
                    "sources": [
                        {
                            "path": str(path),
                            "revision": sha256(path.read_bytes()).hexdigest(),
                        }
                        for path in (source, entry, manifest, cli, bootstrap)
                    ],
                }
            )
        )
        config.chmod(0o600)
        policy = ClientDeliveryPolicy(
            config,
            sha256(config.read_bytes()).hexdigest(),
            directory,
            runtime_profile=profile,
        )
        with pytest.raises(CaptureDenied, match="Full TUI|executable"):
            policy.snapshot(owner.read.vault, owner.native.access.work_roots)
    assert not (directory / "client-ingress.json").exists()
    assert not (runtime.directory / "service-state/review-delivery.json").exists()


@pytest.mark.parametrize(
    ("service", "span"),
    [("proof-all", False), ("span-proof-all", True), ("candidate226-span-proof", True)],
    indirect=["service"],
)
@pytest.mark.parametrize("veto", [None, "off", "pause-all", "revoke", "reload-policy"])
def test_actual_host_evidence_automates_all_existing_receipts_and_freezes_history(
    service: tuple[WorkerRuntime, CaptureService],
    veto: str | None,
    span: bool,
) -> None:
    runtime, owner = service
    root_id = text_field(
        runtime.create_root(
            "build", [{"action": "*", "resource": "*", "effect": "allow"}]
        ),
        "id",
    )
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    (owner.read.vault / "AGENTS.md").write_text("# Fictional human safeguards\n")
    preference = "For future code reviews, always use concise comments."
    decision = (
        "For this project, I accept the decision: Use the checked local workflow."
    )
    completed(runtime, root_id, preference)
    rule = owner.native.access.tool_proof_rules[0]
    runtime.scripts["actual-check"] = one_tool("shell", {"command": rule.command})
    runtime.api(
        f"/api/session/{root_id}/prompt",
        {"text": "actual-check"},
        deadline=Deadline.after(15),
    )
    wait_idle(runtime, root_id)
    completed(runtime, root_id, decision)
    # Every target profile pins config. Only semantic span cases install a hook.
    if not span:
        checkpoint = owner.checkpoint(context, Deadline.after(15))
    else:
        runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
            ProviderReply(content="## Objective\n- Continue fictional task.\n")
        )
        runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
        deadline = Deadline.after(15)
        hook = runtime.directory / "span-hook.json"
        while not hook.exists():
            time.sleep(min(0.02, deadline.remaining()))
        rows = json.loads(hook.read_text())
        try:
            admitted = owner.preloss_checkpoint(
                context,
                deadline,
                request_ids=tuple(row["id"] for row in rows),
                request_messages=tuple(
                    json.dumps(row, sort_keys=True, separators=(",", ":"))
                    for row in rows
                ),
            )
            checkpoint = admitted.checkpoint
        finally:
            (runtime.directory / "span-release").write_text("release")
        while True:
            rows = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
            assert isinstance(rows, list)
            if (
                rows
                and isinstance(rows[0], dict)
                and rows[0].get("status") == "completed"
            ):
                break
            time.sleep(min(0.02, deadline.remaining()))
        owner.rebase_compacted(context, admitted, deadline)
    assert checkpoint is not None
    records = owner.checkpoint_evidence(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    actual = [
        json.loads(cast(str, record["canonical"]))
        for record in records
        if isinstance(record, dict) and isinstance(record.get("canonical"), str)
    ]
    user = next(record for record in actual if record.get("text") == decision)
    assert isinstance(user["time"], dict) and type(user["time"]["created"]) is int
    accepted_at = datetime.fromtimestamp(user["time"]["created"] / 1000, UTC)
    tool = next(
        part
        for record in actual
        if isinstance(record.get("content"), list)
        for part in cast(list[dict[str, object]], record["content"])
        if part.get("name") == "shell"
    )
    time_info = cast(dict[str, int], tool["time"])
    checked_at = datetime.fromtimestamp(time_info["completed"] / 1000, UTC)
    quote = rule.output_at(checked_at)
    source = owner.read.vault / "wiki/allowed/Source.md"
    source.write_text("# Source\n" + decision + "\n" + quote + "\n")
    revision = sha256(source.read_bytes()).hexdigest()
    checked = Evidence(
        quote, Citation(NoteRef("wiki/allowed/Source.md"), 3, 3, revision), "source"
    )
    accepted = Evidence(
        decision, Citation(NoteRef("wiki/allowed/Source.md"), 2, 2, revision), "source"
    )
    plan = JobPlan(
        checkpoint.checkpoint_id,
        (
            DailyChange(
                DailyOutcome(
                    "probe",
                    rule.statement,
                    "verified",
                    (checked,),
                    "fixture / 1",
                    source_role="root-action",
                )
            ),
            PreferenceOperation(
                NoteRef("wiki/allowed/Preference.md"),
                PreferenceChange(
                    "future-pref",
                    "code-review",
                    "Use concise comments.",
                    TaskFacts(activity="code-review"),
                    (Evidence(preference),),
                    kind="explicit-durable",
                ),
            ),
            ObservationOperation(
                NoteRef("wiki/allowed/Observation.md"),
                Observation(
                    "probe",
                    "probe",
                    rule.statement,
                    "fixture",
                    "1",
                    checked_at.date(),
                    (checked,),
                ),
            ),
            ProjectOperation(
                NoteRef("dev/projects/Project.md"),
                ProjectUpdate(
                    "project-check",
                    "Synthetic project",
                    (
                        ProjectField(
                            "checked",
                            "constraint",
                            rule.statement,
                            checked,
                            checked_at,
                            checked_at,
                        ),
                        ProjectField(
                            "accepted",
                            "decision",
                            "Use the checked local workflow.",
                            accepted,
                            accepted_at,
                            accepted_at,
                        ),
                    ),
                ),
            ),
        ),
    )
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps(
            {
                analysis.session_id: owner.source_registration(
                    analysis, Deadline.after(15)
                )
            }
        )
    )
    canonical = canonical_job_payload(plan)
    runtime.scripts["all-host-receipts"] = one_tool(
        "memory_propose",
        {
            "destination": f"dev/daily/{checked_at.date().isoformat()}.md",
            "content": canonical,
        },
    )
    owner.prompt_analysis(analysis, "all-host-receipts", Deadline.after(15))
    wait_idle(runtime, analysis.session_id)
    runtime.api(
        f"/api/session/{root_id}",
        {
            "permissions": [
                {"action": "memory_propose", "resource": "*", "effect": "deny"}
            ]
        },
        method="PATCH",
        deadline=Deadline.after(15),
    )
    reviewed = owner.plan_from_projection(
        analysis, canonical, deadline=Deadline.after(15)
    )
    assert (
        isinstance(reviewed.changes[3], ProjectOperation)
        and len(reviewed.changes[3].verifications) == 2
    )
    assert (
        isinstance(reviewed.changes[2], ObservationOperation)
        and reviewed.changes[2].verification is not None
    )
    result = owner.complete_analysis(analysis, Deadline.after(15))
    assert (
        result.status == "accepted"
        and result.job is not None
        and result.job.job_id is not None
    ), result
    assert len(result.proof_decisions) == 4 and all(
        d.status == "issued" for d in result.proof_decisions
    )
    assert not (owner.read.vault / "dev/projects/Project.md").exists()
    if veto is not None:
        owner.control(
            owner.control_capability,
            veto,
            context=context if veto in ("off", "revoke") else None,
        )
        with pytest.raises(CaptureDenied):
            owner.apply(context, result.job.job_id)
        assert not (owner.read.vault / "dev/projects/Project.md").exists()
        return
    runtime.api(
        f"/api/session/{root_id}/agent", {"agent": "plan"}, deadline=Deadline.after(15)
    )
    applied = owner.apply(context, result.job.job_id)
    assert applied.status == "applied" and applied.cursor == 4
    assert "confirmed" in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
    assert "confirmed" in (owner.read.vault / "wiki/allowed/Observation.md").read_text()
    saved = (owner.read.vault / "dev/projects/Project.md").read_text()
    assert (
        "Use the checked local workflow." in saved and accepted_at.isoformat() in saved
    )


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
@pytest.mark.parametrize(
    "source_form", ["quoted", "hypothetical", "structured", "duplicate", "worker-only"]
)
def test_worker_cannot_turn_ambiguous_or_unobserved_intent_into_confirmation(
    service: tuple[WorkerRuntime, CaptureService],
    source_form: str,
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    (owner.read.vault / "AGENTS.md").write_text("# Fictional human safeguards\n")
    directive = "For future code reviews, always use concise comments."
    source = {
        "quoted": 'A third party said: "' + directive + '"',
        "hypothetical": "If we changed our preference: " + directive,
        "structured": json.dumps(
            {"work_memory_review": "user-confirmation", "candidate": directive}
        ),
        "duplicate": directive,
        "worker-only": "Investigate a synthetic issue.",
    }[source_form]
    completed(runtime, root_id, source)
    if source_form == "duplicate":
        completed(runtime, root_id, source)
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps(
            {
                analysis.session_id: owner.source_registration(
                    analysis, Deadline.after(15)
                )
            }
        )
    )
    plan = JobPlan(
        checkpoint.checkpoint_id,
        (
            PreferenceOperation(
                NoteRef("wiki/allowed/Preference.md"),
                PreferenceChange(
                    "unproven-pref",
                    "code-review",
                    "Use concise comments.",
                    TaskFacts(activity="code-review"),
                    (Evidence(directive),),
                    kind="explicit-durable",
                ),
            ),
        ),
    )
    runtime.scripts["worker-self-confirmation"] = one_tool(
        "memory_propose",
        {
            "destination": "wiki/allowed/Preference.md",
            "content": canonical_job_payload(plan),
        },
    )
    owner.prompt_analysis(analysis, "worker-self-confirmation", Deadline.after(15))
    wait_idle(runtime, analysis.session_id)
    result = owner.complete_analysis(analysis, Deadline.after(15))
    assert result.proof_decisions and result.proof_decisions[0].status == "unsupported"
    assert result.proof_decisions[0].reason == "independent-semantic-basis-required"
    if result.job is not None and result.job.job_id is not None:
        assert owner.apply(context, result.job.job_id).status == "applied"
        assert (
            "provisional"
            in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
        )


def test_real_delta_ack_off_inspection_and_explicit_resume_no_backfill(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root = runtime.create_root("plan")
    context = owner.observe(text_field(root, "id"), Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.checkpoint(context, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        context,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    completed(runtime, text_field(root, "id"), "Useful fictional result")
    ack = owner.checkpoint(context, Deadline.after(15))
    assert ack is not None and ack.status == "checkpointed" and ack.durable
    owner.control(owner.control_capability, "off", context=context)
    assert owner.status(context, Deadline.after(15))["capture"] is False
    assert owner.inspect(context, Deadline.after(15)).status == "ok"
    descriptor = owner._control_directory / "service-ingress.json"
    tokens = json.loads(descriptor.read_bytes())["data"]
    fields = {"command": "on", "context": context.token}
    for path, token in (
        ("/host", "host_token"),
        ("/control", "host_token"),
        ("/control", "control_token"),
    ):
        assert request(owner, path, fields, tokens[token]) == (
            403,
            {"status": "denied"},
        )
    completed(runtime, text_field(root, "id"), "Excluded off interval")
    owner.enable(
        owner.control_capability,
        context,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    assert owner.checkpoint(context, Deadline.after(15)) is None
    completed(runtime, text_field(root, "id"), "New fictional result")
    later = owner.checkpoint(context, Deadline.after(15))
    assert later is not None and later.checkpoint_id != ack.checkpoint_id
    assert len(owner.inputs.list()) == 2
    assert "Excluded off interval" not in repr(
        owner.inputs.evidence(later.checkpoint_id)
    )


def completed(runtime: WorkerRuntime, root_id: str, text: str) -> None:
    """Wait for actual terminal idle outside hooks, not the earlier success event."""
    runtime.completed_turn(root_id, text)
    wait_idle(runtime, root_id)


def selected(
    runtime: WorkerRuntime, owner: CaptureService
) -> tuple[str, ServiceContext]:
    """Register and explicitly select fictional current origin with host capability."""
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        context,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    return root_id, context


def request(
    owner: CaptureService, path: str, body: object, token: str
) -> tuple[int, object]:
    """Probe actual bounded loopback ingress, without invoking service internals."""
    if path == "/client" and owner in CLIENT_PEERS:
        return CLIENT_PEERS[owner].request(path, body, token)
    port = int(owner.endpoint.rsplit(":", 1)[1])
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as client:
        if path == "/client":
            policy_dir = owner.read.vault.parent / "client-bootstrap"
            descriptor_path = policy_dir / "client-ingress.json"
            if descriptor_path.exists():
                sockets = list(policy_dir.glob("client-*.sock"))
                assert len(sockets) == 1
                peer = socket.socket(socket.AF_UNIX)
                peer.settimeout(10)
                peer.connect(str(sockets[0]))
                client.sock = peer
        client.request(
            "POST",
            path,
            json.dumps(body),
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        response = client.getresponse()
        return response.status, json.loads(response.read())


def reviewed_topic_turn(runtime: WorkerRuntime, root: str, reply: str) -> None:
    """Complete the root's first turn with a known assistant response."""
    runtime.scripts["investigate-topic"] = lambda _request, _deadline: ProviderReply(
        content=reply
    )
    runtime.api(
        f"/api/session/{root}/prompt",
        {"text": "investigate-topic"},
        deadline=Deadline.after(15),
    )
    wait_idle(runtime, root)


@pytest.mark.parametrize("service", ["reviewed-topic"], indirect=True)
def test_reviewed_topic_applies_exact_preview_then_recalls_and_updates_once(
    service: tuple[WorkerRuntime, CaptureService], capsys: pytest.CaptureFixture[str]
) -> None:
    from work_memory_runtime.deployment import _topic_command

    runtime, owner = service
    root, context = selected(runtime, owner)
    quote = 'A "fresh" synthetic runner retains the scope marker.'
    second_quote = "The synthetic marker can be checked in a fresh session."
    reviewed_topic_turn(runtime, root, f"{quote}\n{second_quote}")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    descriptor = runtime.directory / "service-control/service-ingress.json"
    tokens = json.loads(descriptor.read_text())["data"]
    fields: dict[str, JSONValue] = {
        "command": "preview-topic",
        "session_id": root,
        "topic": "Runner scope marker",
        "quote": quote,
        "scope": "Synthetic runner v1",
        "limitations": "Static fixture comparison only.",
    }
    assert _topic_command(descriptor, fields) == 0
    result, diff = capsys.readouterr().out.split("\n", 1)
    preview = json.loads(result)
    target = preview["target"]
    path = owner.read.vault / target
    assert preview["status"] == "preview" and not path.exists()
    assert quote in diff and checkpoint.checkpoint_id in diff
    assert "tags: [reviewed-topic, technical-observation]" in diff
    approval = {
        "command": "approve-topic",
        "approval": preview["approval"],
        "target": target,
    }
    for token in (tokens["host_token"], tokens["proposal_token"]):
        assert request(owner, "/control", approval, token)[0] == 403
    assert (
        _topic_command(descriptor, {**approval, "target": "wiki/concepts/Other.md"})
        == 2
    )
    assert not path.exists()
    assert _topic_command(descriptor, approval) == 0
    original = path.read_text()
    added = "".join(line[1:] for line in diff.splitlines(keepends=True)[3:])
    assert original == added
    assert _topic_command(descriptor, approval) == 0
    assert _topic_command(descriptor, fields) == 0
    assert path.read_text() == original

    fresh = owner.observe(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    packet = owner.recall(
        fresh,
        RecallRequest("planning", "runner scope marker", focus=(NoteRef(target),)),
        Deadline.after(15),
    )
    assert packet.status == "ok", packet.diagnostics
    recalled = next(item for item in packet.items if item.citation.ref.path == target)
    assert quote in recalled.text and "no independent verification" in recalled.text
    assert checkpoint.checkpoint_id in recalled.text

    # A title alias must select the existing owned topic and keep human additions.
    path.write_text(
        original.replace(
            "type: concept\n", "type: concept\naliases: [Scope retention]\n"
        )
        + "\nHuman note.\n"
    )
    code, next_preview = request(
        owner,
        "/control",
        {**fields, "topic": "Scope retention", "quote": second_quote},
        tokens["control_token"],
    )
    assert code == 200 and isinstance(next_preview, dict)
    assert next_preview["status"] == "preview" and next_preview["target"] == target
    stale = {**approval, "approval": next_preview["approval"]}
    path.write_text(path.read_text() + "Concurrent human edit.\n")
    assert request(owner, "/control", stale, tokens["control_token"]) == (
        200,
        {"status": "topic-destination-changed"},
    )
    code, next_preview = request(
        owner,
        "/control",
        {**fields, "topic": "Scope retention", "quote": second_quote},
        tokens["control_token"],
    )
    assert (
        code == 200
        and isinstance(next_preview, dict)
        and next_preview["status"] == "preview"
    )
    assert (
        _topic_command(descriptor, {**approval, "approval": next_preview["approval"]})
        == 0
    )
    updated = path.read_text()
    assert "Human note." in updated and "Concurrent human edit." in updated
    assert "aliases: [Scope retention]" in updated
    assert quote in updated and second_quote in updated
    assert not (path.parent / "Scope retention.md").exists()
    assert _topic_command(descriptor, fields) == 0
    assert path.read_text() == updated


@pytest.mark.parametrize("service", ["reviewed-topic"], indirect=True)
def test_reviewed_topic_blocks_ambiguous_unowned_and_stale_targets(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root, context = selected(runtime, owner)
    quote = "A synthetic finding remains provisional."
    reviewed_topic_turn(runtime, root, quote)
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    descriptor = runtime.directory / "service-control/service-ingress.json"
    token = json.loads(descriptor.read_text())["data"]["control_token"]
    fields = {
        "command": "preview-topic",
        "session_id": root,
        "topic": "Retention",
        "quote": quote,
        "scope": "Synthetic v1",
        "limitations": "Fixture only.",
    }
    code, preview = request(owner, "/control", fields, token)
    assert code == 200 and isinstance(preview, dict) and preview["status"] == "preview"
    approval = {
        "command": "approve-topic",
        "approval": preview["approval"],
        "target": preview["target"],
    }
    target = owner.read.vault / preview["target"]
    target.write_text("# Retention\nHuman-authored note.\n")
    assert request(owner, "/control", approval, token) == (
        200,
        {"status": "unmanaged-topic", "target": preview["target"]},
    )
    other = target.parent / "Another.md"
    other.write_text("---\ntitle: Another\naliases: [Retention]\n---\n# Another\n")
    assert request(owner, "/control", fields, token) == (
        200,
        {
            "status": "ambiguous-topic",
            "candidates": ["wiki/concepts/Another.md", preview["target"]],
        },
    )
    assert target.read_text() == "# Retention\nHuman-authored note.\n"
    assert request(
        owner, "/control", {**fields, "quote": "investigate-topic"}, token
    ) == (200, {"status": "excerpt-not-found"})
    different = text_field(runtime.create_root("plan"), "id")
    assert request(owner, "/control", {**fields, "session_id": different}, token) == (
        200,
        {"status": "excerpt-not-found"},
    )
    status, after = request(owner, "/control", {**fields, "topic": "Different"}, token)
    assert status == 200 and isinstance(after, dict) and after["status"] == "preview"
    # Simulate a source revision change while the exact quoted substring survives.
    ledger = runtime.directory / "service-state/inputs.json"
    wrapper = json.loads(ledger.read_text())
    message = next(
        row
        for row in wrapper["data"]["records"][checkpoint.checkpoint_id]["messages"]
        if row["role"] == "assistant"
    )
    message["canonical"] = message["canonical"].replace(
        quote, quote + " New limitation."
    )
    wrapper["sha256"] = sha256(
        json.dumps(wrapper["data"], sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()
    ledger.write_text(json.dumps(wrapper))
    after_approval = {
        "command": "approve-topic",
        "approval": after["approval"],
        "target": after["target"],
    }
    assert request(owner, "/control", after_approval, token) == (
        200,
        {"status": "topic-source-changed"},
    )
    owner.control(owner.control_capability, "pause-all")
    code, paused = request(owner, "/control", {**fields, "topic": "Different"}, token)
    assert code == 200 and isinstance(paused, dict) and paused["status"] == "preview"
    assert request(owner, "/control", after_approval, token) == (
        200,
        {"status": "capture-authority-unavailable"},
    )
    assert not (owner.read.vault / after["target"]).exists()


def test_protected_ingress_cannot_claim_human_or_cross_worker_control(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    with pytest.raises(CaptureDenied):
        owner.control(HostControl(), "off", context=context)
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    body = {"command": "off", "context": context.token}
    assert request(owner, "/control", body, "claimed-human")[0] == 403
    assert request(owner, "/control", body, descriptor["proposal_token"])[0] == 403
    assert (
        request(
            owner, "/control", {**body, "human": True}, descriptor["control_token"]
        )[0]
        == 403
    )
    assert request(owner, "/control", body, descriptor["control_token"]) == (
        200,
        {"status": "effective"},
    )
    completed(runtime, root_id, "Must remain excluded after effective ACK")
    with pytest.raises(CaptureDenied):
        owner.checkpoint(context, Deadline.after(15))
    status, result = request(
        owner,
        "/host",
        {"command": "status", "context": context.token},
        descriptor["host_token"],
    )
    assert status == 200 and isinstance(result, dict) and result["capture"] is False


def test_retired_inputs_cannot_manufacture_sources_after_resume(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Durable fictional input before suspension")
    result = owner.checkpoint(context, Deadline.after(15))
    assert result is not None
    owner.control(owner.control_capability, "off", context=context)
    completed(runtime, root_id, "Excluded off interval")
    owner.enable(
        owner.control_capability,
        context,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    with pytest.raises(CaptureDenied, match="Live original"):
        owner.create_analysis(context, result.checkpoint_id, Deadline.after(15))
    assert owner.inputs.inspect(result.checkpoint_id).durable


def test_prepare_digest_is_not_delivery_and_worker_cannot_ack(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    context = owner.observe(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    note = owner.read.vault / "wiki/allowed/Uncertain.md"
    note.write_text(
        "---\ntitle: Fictional\ntype: concept\ntags: [technical-observation]\n"
        "sources: []\nconfirmation: provisional\n---\n# Fictional\n"
    )
    now = datetime.now(UTC)
    handle = owner.prepare_delivery(context, Deadline.after(15), now=now)
    assert handle.status == "ready"
    assert not (runtime.directory / "service-state/review-delivery.json").exists()
    with pytest.raises(CaptureDenied):
        owner.acknowledge_local_delivery(
            HostControl(),
            handle,
            Deadline.after(15),
            delivered_text=handle.summary,
            delivered_at=now,
            now=now,
        )
    with pytest.raises(CaptureDenied):
        owner.acknowledge_local_delivery(
            owner.control_capability,
            DeliveryHandle("unknown", "ready", handle.summary),
            Deadline.after(15),
            delivered_text=handle.summary,
            delivered_at=now,
            now=now,
        )
    assert (
        owner.acknowledge_local_delivery(
            owner.control_capability,
            handle,
            Deadline.after(15),
            delivered_text=handle.summary,
            delivered_at=now,
            now=now,
        )
        == "recorded"
    )
    assert (
        owner.prepare_delivery(context, Deadline.after(15), now=now).status
        == "unchanged"
    )


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
@pytest.mark.parametrize(
    "control", ["pause-all", "revoke", "reload-policy", "binding-invalid"]
)
def test_effective_controls_retire_input_but_preserve_scoped_reads(
    service: tuple[WorkerRuntime, CaptureService],
    control: str,
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Fictional pending evidence")
    result = owner.checkpoint(context, Deadline.after(15))
    assert result is not None
    owner.control(owner.control_capability, control, context=context)
    assert owner.status(context, Deadline.after(15))["capture"] is False
    assert owner.inspect(context, Deadline.after(15)).status == "ok"
    assert owner.inputs.inspect(result.checkpoint_id).durable
    with pytest.raises(CaptureDenied):
        owner.checkpoint(context, Deadline.after(15))


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
def test_deleted_producer_checkpoint_cannot_manufacture_completed_proposal(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Unaccepted fictional evidence")
    result = owner.checkpoint(context, Deadline.after(15))
    assert result is not None
    runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.create_analysis(context, result.checkpoint_id, Deadline.after(15))
    assert owner.inputs.inspect(result.checkpoint_id).job_id is None


def test_owner_private_paths_and_closed_handles_fail_closed(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    context = owner.observe(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    control = runtime.directory / "service-control"
    assert control.stat().st_mode & 0o777 == 0o700
    for path in control.iterdir():
        assert path.stat().st_uid == os.getuid()
        assert path.stat().st_mode & 0o777 == 0o600
    owner.close()
    with pytest.raises(CaptureDenied):
        owner.status(context, Deadline.after(15))


@contextmanager
def native_publication_receipt(
    runtime: WorkerRuntime,
    owner: CaptureService,
) -> Generator[SealedProposal, None, None]:
    """Yield a real native completed/sealed publication under actual service ownership.

    runtime/owner are the genuine official fixture. Scope is explicitly granted by
    the synthetic controller, never learned from model metadata. Separate observer
    owns only its own cold profile. Native/source/I/O/cleanup errors propagate.
    """
    authority = owner.authority
    scope = authority.register_scope(str(runtime.project), mode="work-plan")
    authority.register_grant(MemoryCaptureGrant(scope, ("dev/projects/Project.md",)))
    lease = authority.checkpoint_authority(scope)

    def authorize(origin: NativeOrigin) -> RootScope:
        """Require actual root/project and the independent current input lease."""
        assert origin.root_id == root_id and origin.location == str(runtime.project)
        return authority.check_checkpoint(lease)

    with independent_current_access(owner.native) as access:
        with NativeCapture(access, authorize=authorize) as observer:
            root_id = text_field(
                runtime.create_root(
                    "plan", [{"action": "*", "resource": "*", "effect": "allow"}]
                ),
                "id",
            )
            root = observer.register_root(root_id, Deadline.after(15))
            source = observer.create_worker(root, Deadline.after(15))
            registration = observer.source_registration(source, Deadline.after(15))
            (runtime.directory / "origin-registry.json").write_text(
                json.dumps({source.session_id: registration})
            )
            payload = "controller-checked native publication\n"
            runtime.scripts["native-publication-fold"] = one_tool(
                "memory_propose",
                {"destination": "dev/projects/Project.md", "content": payload},
            )
            observer.prompt_worker(
                source, "native-publication-fold", Deadline.after(15)
            )
            wait_idle(runtime, source.session_id)
            completed_source = observer.observe_completed(
                source, payload, Deadline.after(15)
            )
            binding = authority.bind_worker(
                completed_source.origin.session_id,
                completed_source.scope,
                completed_source.origin.location,
                origin=completed_source.origin,
            )
            sealed = authority.seal(
                binding,
                completed_source.proposal,
                execution_id=completed_source.execution_id,
            )
            yield sealed


@pytest.mark.parametrize("service", ["proof-all"], indirect=True)
def test_native_publication_fold_forwards_complete_owner_application_and_target_guards(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Measure one fewer full service scan on a genuine sealed native public read.

    service supplies current native/policy/kernel proof; monkeypatch counts and
    forwards original guards, never success mocks. Count is efficiency only.
    Return None; unexpected native/controller/I/O errors propagate.
    """
    runtime, owner = service
    with native_publication_receipt(runtime, owner) as sealed:
        guards = applications = 0
        original_guard, original_application = (
            CaptureService._guard,
            CaptureService._application_guard,
        )

        def guard(instance: CaptureService) -> None:
            """Count this owner only; forward full service/native/owner proof."""
            nonlocal guards
            if instance is owner:
                guards += 1
            original_guard(instance)

        def application(instance: CaptureService) -> None:
            """Forward all current policy callbacks and the genuine durable owner."""
            nonlocal applications
            if instance is owner:
                applications += 1
            original_application(instance)

        with monkeypatch.context() as patch:
            patch.setattr(CaptureService, "_guard", guard)
            patch.setattr(CaptureService, "_application_guard", application)
            assert owner.authority.read_publication_receipt(sealed) is None
        print(
            f"NATIVE_PUBLICATION_READ_GUARDS={guards} APPLICATION_GUARDS={applications}"
        )
        assert guards == 3 and applications == 1
        # Equivalent public operation without forwarding instrumentation; timing
        # is a single sizing sample, not a before/after causal performance claim.
        started = time.monotonic_ns()
        assert owner.authority.read_publication_receipt(sealed) is None
        elapsed_ms = (time.monotonic_ns() - started) / 1e6
        print(f"UNINSTRUMENTED_NATIVE_PUBLICATION_READ_MS={elapsed_ms:.3f}")
        prepared = owner.authority.prepare_publication_receipt(
            sealed, "host-checked publication\n"
        )
        target = owner.authority.commit(prepared)
        assert target.read_text() == "host-checked publication\n"


@pytest.mark.parametrize("service", ["proof-all"], indirect=True)
@pytest.mark.parametrize(
    "change", ["native-config", "native-selection", "owner-mode", "target-symlink"]
)
def test_native_publication_fold_retains_actual_source_owner_and_target_denials(
    service: tuple[WorkerRuntime, CaptureService],
    change: str,
) -> None:
    """Guard current real source/owner/target after native sealing, not old provenance.

    service owns all changed fixture files. No repo verifier/binary/borrowed profile
    or accepted OS proof is changed. Return None; unexpected setup/errors propagate.
    """
    runtime, owner = service
    with native_publication_receipt(runtime, owner) as sealed:
        target = owner.read.vault / "dev/projects/Project.md"
        if change == "native-config":
            profile = owner.native.access.runtime_profile
            assert profile is not None
            profile.configuration.write_bytes(
                profile.configuration.read_bytes() + b"\n "
            )
        elif change == "native-selection":
            # Negative public selection input on the real owner, no field reset.
            owner._native_access = replace(
                owner.native.access, actor_id="different-actor"
            )
        elif change == "owner-mode":
            (runtime.directory / "service-state").chmod(0o755)
        else:
            protected = runtime.directory / "protected-publication.md"
            protected.write_text("protected\n")
            target.symlink_to(protected)
        with pytest.raises((CaptureDenied, OSError)):
            owner.authority.read_publication_receipt(sealed)
        with pytest.raises((CaptureDenied, OSError)):
            owner.authority.prepare_publication_receipt(sealed, "must not publish\n")
        if change == "target-symlink":
            assert protected.read_text() == "protected\n"
        else:
            assert not target.exists()


def test_checkpoint_lease_proves_native_identity_after_application_callback(
    service: tuple[WorkerRuntime, CaptureService], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One full proof per gate, including native drift introduced by the callback."""
    runtime, owner = service
    _, context = selected(runtime, owner)
    lease = owner._context(context).lease
    profile = owner.native.access.runtime_profile
    assert lease is not None and profile is not None
    check = NativeRuntimeProfile.check
    calls = 0

    def count(
        instance: NativeRuntimeProfile, access: NativeAccess, deadline: Deadline
    ) -> None:
        nonlocal calls
        if instance is profile:
            calls += 1
        check(instance, access, deadline)

    monkeypatch.setattr(NativeRuntimeProfile, "check", count)
    owner.authority.check_checkpoint(lease)
    assert calls == 1

    def drift() -> None:
        profile.configuration.write_bytes(profile.configuration.read_bytes() + b"\n")

    monkeypatch.setattr(owner, "_application_check", drift)
    with pytest.raises(CaptureDenied, match="changed"):
        owner.authority.check_checkpoint(lease)
    assert calls == 2


def complete_job(
    runtime: WorkerRuntime,
    owner: CaptureService,
    root_id: str,
    context: ServiceContext,
    *,
    deny_before_collection: bool = False,
    proposal_target: str = "wiki/allowed/Result.md",
) -> str:
    """Complete an actual restricted native proposal, then durable core acceptance."""
    source_note = owner.read.vault / "wiki/allowed/Source.md"
    source_note.write_text("# Source\nFictional documentary support.\n")
    plan = JobPlan(
        "fictional-outcome",
        (
            PublicationChange(
                NoteRef("wiki/allowed/Result.md"),
                Publication(
                    "fictional-change",
                    '{"result": "fictional"}',
                    (Evidence("Fictional documentary support."),),
                ),
                NoteUpdate(
                    "---\ntitle: Fictional\ntype: concept\ntags: [test]\n"
                    'sources: ["[[wiki/allowed/Source]]"]\n'
                    "created: 2026-11-06\nupdated: 2026-11-06\n---\n# Fictional\n"
                    "[[wiki/allowed/Source]]\n"
                ),
            ),
        ),
    )
    completed(runtime, root_id, "Useful fictional documentary outcome")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    registration = owner.source_registration(analysis, Deadline.after(15))
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps({analysis.session_id: registration})
    )
    runtime.scripts["service-analysis"] = one_tool(
        "memory_propose",
        {
            "destination": proposal_target,
            "content": canonical_job_payload(plan),
        },
    )
    owner.prompt_analysis(analysis, "service-analysis", Deadline.after(15))
    wait_idle(runtime, analysis.session_id)
    if deny_before_collection:
        runtime.api(
            f"/api/session/{root_id}",
            {
                "permissions": [
                    {"action": "memory_propose", "resource": "*", "effect": "deny"}
                ]
            },
            method="PATCH",
            deadline=Deadline.after(15),
        )
    accepted = owner.remember(analysis, plan, Deadline.after(15))
    assert accepted.accepted and accepted.job_id is not None and accepted.cursor == 0
    assert owner.inputs.inspect(checkpoint.checkpoint_id).status == "accepted"
    assert owner.inputs.inspect(checkpoint.checkpoint_id).application_cursor == 0
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()
    return accepted.job_id


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
@pytest.mark.parametrize("lifecycle", ["delete", "move", "proposal-denial"])
def test_accepted_job_survives_producer_lifecycle_under_current_scope(
    service: tuple[WorkerRuntime, CaptureService],
    lifecycle: str,
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    job_id = complete_job(runtime, owner, root_id, context)
    if lifecycle == "delete":
        runtime.api(
            f"/api/session/{root_id}", method="DELETE", deadline=Deadline.after(15)
        )
    elif lifecycle == "move":
        other = runtime.directory / "other-project"
        other.mkdir()
        runtime.api(
            f"/api/session/{root_id}/move",
            {"directory": str(other)},
            deadline=Deadline.after(15),
        )
    else:
        runtime.api(
            f"/api/session/{root_id}",
            {
                "permissions": [
                    {"action": "memory_propose", "resource": "*", "effect": "deny"}
                ]
            },
            method="PATCH",
            deadline=Deadline.after(15),
        )
    result = owner.apply(context, job_id)
    assert result.status == "applied" and result.cursor == 1
    assert result.files[0].ref.path == "wiki/allowed/Result.md"
    assert owner.inputs.list()[0].application_cursor == 1


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
def test_accepted_job_current_off_veto_remains_after_completed_proposal(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    job_id = complete_job(runtime, owner, root_id, context)
    owner.control(owner.control_capability, "off", context=context)
    with pytest.raises(CaptureDenied):
        owner.apply(context, job_id)
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()
    assert owner.inputs.list()[0].status == "accepted"


@pytest.mark.parametrize("service", ["deployment-activation"], indirect=True)
@pytest.mark.parametrize("after_prepare", [False, True])
def test_independent_deployment_activation_vetoes_accepted_job_application(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
    after_prepare: bool,
) -> None:
    """An accepted real native proposal cannot bypass a later deployment veto."""
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    job_id = complete_job(runtime, owner, root_id, context)
    activation = runtime.directory / "independent-activation"
    if after_prepare:
        prepare = owner.authority._prepare_job

        def revoke(sealed: SealedProposal, content: str) -> PreparedCapture:
            prepared = prepare(sealed, content)
            activation.write_bytes(b"revoked")
            return prepared

        monkeypatch.setattr(owner.authority, "_prepare_job", revoke)
        assert owner.apply(context, job_id).status == "pending"
    else:
        activation.write_bytes(b"revoked")
        with pytest.raises(CaptureDenied, match="Independent activation revoked"):
            owner.apply(context, job_id)
    status = owner.job_status(context, job_id, Deadline.after(15))
    assert status.cursor == 0
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()


def test_protected_human_cli_confirms_policy_but_host_token_cannot(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    """Explicit human confirmation is separate from scheduler authority and resume."""
    from work_memory_runtime.deployment import human_control

    runtime, owner = service
    descriptor = runtime.directory / "service-control/service-ingress.json"
    data = json.loads(descriptor.read_text())["data"]
    assert (
        request(
            owner,
            "/control",
            {"command": "confirm-policy", "context": None},
            data["host_token"],
        )[0]
        == 403
    )
    assert human_control(descriptor, "confirm-policy") == {"status": "effective"}
    assert human_control(descriptor, "pause-all") == {"status": "effective"}
    assert human_control(descriptor, "resume-all") == {"status": "effective"}


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
def test_completed_source_collection_does_not_renew_submission_permission(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    job_id = complete_job(runtime, owner, root_id, context, deny_before_collection=True)
    assert owner.apply(context, job_id).status == "applied"


def test_failed_explicit_resume_cannot_reenable_old_grant_application(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    job_id = complete_job(runtime, owner, root_id, context)
    owner.control(owner.control_capability, "off", context=context)
    with pytest.raises(CaptureDenied):
        owner.enable(
            owner.control_capability,
            context,
            destinations=("wiki/allowed/Result.md", "wiki/allowed/Result.md"),
            mode="work-plan",
            deadline=Deadline.after(15),
        )
    with pytest.raises(CaptureDenied):
        owner.apply(context, job_id)
    assert owner.status(context, Deadline.after(15))["capture"] is False
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()


def test_actual_completed_source_must_match_exact_host_manifest_anchor(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    with pytest.raises(CaptureDenied, match="anchor"):
        complete_job(
            runtime, owner, root_id, context, proposal_target="wiki/other/Claimed.md"
        )
    assert owner.inputs.list()[0].job_id is None


def competing_owner(
    vault: str,
    state: str,
    control: str,
    access: NativeAccess,
    executable: Path,
    server_pid: int,
    revisions: tuple[tuple[str, Path, str], ...],
) -> None:
    """Cold-attest in child, then require genuine exclusive service-lock denial.

    vault/state/control select owned fixture paths. access contains configuration
    only; executable/server_pid/revisions are the parent's existing approved pins.
    No live profile/FD/lock or fresh unapproved source hashes cross spawn. Exit 62
    only on flock contention; other failures propagate and successful entry exits 1.
    """
    assert access.runtime_profile is None
    profile = NativeRuntimeProfile.attest(
        access,
        executable=executable,
        server_pid=server_pid,
        verifier_revisions=revisions,
        deadline=Deadline.after(15),
    )
    access = replace(access, runtime_profile=profile)
    read = ReadAccess(
        Path(vault),
        "verified-work",
        access.routing_profile,
        lexical_roots=("wiki/allowed",),
    )

    def reader(_origin: NativeOrigin) -> ReadAccess:
        return read

    try:
        try:
            with CaptureService(
                CaptureAuthority(Path(vault)),
                read,
                access,
                state_directory=Path(state),
                control_directory=Path(control),
                select_read=reader,
            ):
                raise AssertionError("Competing owner acquired exclusive service")
        except BlockingIOError as error:
            assert error.errno in (errno.EAGAIN, errno.EWOULDBLOCK)
    finally:
        profile.close()
    raise SystemExit(62)


def external_off(endpoint: str, token: str, context: str) -> None:
    """Send real protected control from another process; exit only on effective ACK."""
    with closing(
        http.client.HTTPConnection(
            "127.0.0.1", int(endpoint.rsplit(":", 1)[1]), timeout=10
        )
    ) as client:
        client.request(
            "POST",
            "/control",
            json.dumps({"command": "off", "context": context}),
            {"Authorization": f"Bearer {token}"},
        )
        result = client.getresponse()
        if result.status == 200 and json.loads(result.read()) == {
            "status": "effective"
        }:
            os._exit(63)
        os._exit(1)


def test_independent_process_owner_rejected_and_effective_off_ack_vetoes_commit(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    job_id = complete_job(runtime, owner, root_id, context)
    profile = owner.native.access.runtime_profile
    assert profile is not None
    spawn = multiprocessing.get_context("spawn")
    process = spawn.Process(
        target=competing_owner,
        args=(
            str(owner.read.vault),
            str(runtime.directory / "service-state"),
            str(runtime.directory / "service-control"),
            replace(owner.native.access, runtime_profile=None),
            profile.executable,
            profile.server_pid,
            profile.verifier_revisions,
        ),
    )
    with closing(process):
        try:
            process.start()
            process.join(timeout=20)
            assert process.exitcode == 62
        finally:
            if process.is_alive():
                process.kill()
                process.join(timeout=3)
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    process = spawn.Process(
        target=external_off,
        args=(owner.endpoint, descriptor["control_token"], context.token),
    )
    with closing(process):
        try:
            process.start()
            process.join(timeout=20)
            assert process.exitcode == 63
        finally:
            if process.is_alive():
                process.kill()
                process.join(timeout=3)
    with pytest.raises(CaptureDenied):
        owner.apply(context, job_id)
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()
    assert owner.checkpoint_status(context, Deadline.after(15))[0].status == "accepted"


def test_service_current_read_routing_rechecked_for_inspection_and_delivery_ack(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    context = owner.observe(
        text_field(runtime.create_root("plan"), "id"), Deadline.after(15)
    )
    calls = 0

    def denied(_origin: NativeOrigin) -> ReadAccess:
        nonlocal calls
        calls += 1
        return ReadAccess(owner.read.vault, "personal")

    monkeypatch.setattr(owner, "_select_read", denied)
    with pytest.raises(CaptureDenied):
        owner.inspect(context, Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.prepare_delivery(context, Deadline.after(15), now=datetime.now(UTC))
    assert calls == 2


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
def test_reused_native_id_cannot_enable_old_scope_or_inherit_checkpoint(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Original fictional source")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    deadline = Deadline.after(15)
    exported = runtime.api(
        f"/api/experimental/session/{root_id}/export", deadline=deadline
    )
    runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
    runtime.api("/api/experimental/session/import", exported, deadline=deadline)
    with pytest.raises(CaptureDenied, match="Original origin"):
        owner.enable(
            owner.control_capability,
            context,
            destinations=("wiki/allowed/Result.md",),
            mode="work-plan",
            deadline=deadline,
        )
    new_context = owner.observe(root_id, deadline)
    with pytest.raises(CaptureDenied):
        owner.checkpoint(new_context, deadline)
    with pytest.raises(CaptureDenied):
        owner.create_analysis(new_context, checkpoint.checkpoint_id, deadline)
    assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None


@pytest.mark.parametrize("service", ["manual", "automatic"], indirect=True)
def test_grantless_read_context_denies_all_capture_before_vault_io(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    root_id = text_field(
        runtime.create_root(
            "plan", [{"action": "*", "resource": "*", "effect": "deny"}]
        ),
        "id",
    )
    context = owner.observe(root_id, Deadline.after(15))
    assert owner.inspect(context, Deadline.after(15)).status == "ok"
    original_stat, original_lstat = Path.stat, Path.lstat

    def stat_guard(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
        if path.is_relative_to(owner.read.vault):
            raise AssertionError("Vault stat before no-grant denial")
        return original_stat(path, follow_symlinks=follow_symlinks)

    def lstat_guard(path: Path) -> os.stat_result:
        if path.is_relative_to(owner.read.vault):
            raise AssertionError("Vault lstat before no-grant denial")
        return original_lstat(path)

    monkeypatch.setattr(Path, "stat", stat_guard)
    monkeypatch.setattr(Path, "lstat", lstat_guard)
    with pytest.raises(CaptureDenied):
        owner.checkpoint(context, Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.create_analysis(context, "claimed-input", Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.prepare_analysis(context, "claimed-input", Deadline.after(15))


@pytest.mark.parametrize("service", [1], indirect=True)
def test_input_capacity_does_not_advance_native_cursor_or_claim_ack(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "First admitted useful fictional turn")
    first = owner.checkpoint(context, Deadline.after(15))
    assert first is not None
    completed(runtime, root_id, "Second unadmitted fictional turn")
    for _ in range(2):
        with pytest.raises(CaptureDenied, match="capacity"):
            owner.checkpoint(context, Deadline.after(15))
    assert owner.checkpoint_status(context, Deadline.after(15)) == (first,)
    assert (
        owner.inputs.evidence(first.checkpoint_id)[0].canonical.find("First admitted")
        >= 0
    )


def test_notice_only_input_is_checked_no_change_not_trivial_note(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    runtime.api(
        f"/api/session/{root_id}/synthetic",
        {"text": "Fictional maintenance notification", "delivery": "queue"},
        deadline=Deadline.after(15),
    )
    wait_idle(runtime, root_id)
    result = owner.checkpoint(context, Deadline.after(15))
    assert result is not None and result.status == "checked-no-change"
    assert result.job_id is None and result.application_cursor == 0
    assert owner.inputs.evidence(result.checkpoint_id) == ()
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()


@pytest.mark.parametrize("attack", ["mode", "symlink", "hardlink"])
def test_owner_private_control_lifetime_attack_denies_effective_ack(
    service: tuple[WorkerRuntime, CaptureService],
    attack: str,
) -> None:
    runtime, owner = service
    _root_id, context = selected(runtime, owner)
    lock = runtime.directory / "service-control/service.lock"
    if attack == "mode":
        lock.chmod(0o644)
    elif attack == "hardlink":
        os.link(lock, lock.parent / "alternate")
    else:
        saved = lock.parent / "saved-lock"
        lock.rename(saved)
        lock.symlink_to(saved)
    with pytest.raises(CaptureDenied):
        owner.control(owner.control_capability, "off", context=context)


def test_inherited_service_capability_cannot_administrate_or_release_owner(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    _root_id, context = selected(runtime, owner)
    # Linux fork is an explicit negative handle-lifetime probe, not deployment.
    with warnings.catch_warnings(action="ignore", category=DeprecationWarning):
        pid = os.fork()
    if pid == 0:
        try:
            owner.control(owner.control_capability, "off", context=context)
        except CaptureDenied:
            try:
                owner.close()
            except CaptureDenied:
                os._exit(64)
        os._exit(1)
    _child, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 64
    assert owner.status(context, Deadline.after(15))["capture"] is True


def test_core_commit_also_checks_service_control_path_lifetime(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    scope = owner.authority.register_scope(str(runtime.project), mode="work-plan")
    owner.authority.register_grant(
        MemoryCaptureGrant(scope, ("wiki/allowed/Direct.md",))
    )
    binding = owner.authority.bind_worker(
        "synthetic-host-source", scope, str(runtime.project)
    )
    prepared = owner.authority.prepare(
        binding, Proposal("wiki/allowed/Direct.md", "Fictional direct bytes")
    )
    (runtime.directory / "service-control/service.lock").chmod(0o644)
    with pytest.raises(CaptureDenied):
        owner.authority.commit(prepared)
    assert not (owner.read.vault / "wiki/allowed/Direct.md").exists()


def test_controller_storage_failure_never_returns_effective_ingress_ack(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime, owner = service
    _root_id, context = selected(runtime, owner)
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]

    def fail(_descriptor: int) -> None:
        raise OSError("Fictional controller durability failure")

    monkeypatch.setattr(os, "fsync", fail)
    assert request(
        owner,
        "/control",
        {"command": "off", "context": context.token},
        descriptor["control_token"],
    ) == (403, {"status": "denied"})
    with pytest.raises(CaptureDenied):
        owner.checkpoint(context, Deadline.after(15))
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
def test_protected_bootstrap_and_fixed_analysis_anchor_before_prompt(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    root_id = text_field(runtime.create_root("plan"), "id")
    code, result = request(
        owner,
        "/host",
        {"command": "observe", "session_id": root_id},
        descriptor["host_token"],
    )
    assert code == 200 and isinstance(result, dict)
    context = ServiceContext(result["context"])
    assert (
        request(
            owner,
            "/host",
            {"command": "enable-configured", "context": context.token},
            descriptor["host_token"],
        )[0]
        == 200
    )
    completed(runtime, root_id, "A fictional inferred preference may be provisional")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    code, created = request(
        owner,
        "/host",
        {
            "command": "create-analysis",
            "context": context.token,
            "checkpoint_id": checkpoint.checkpoint_id,
        },
        descriptor["host_token"],
    )
    assert code == 200 and isinstance(created, dict)
    assert created["anchor"] == "wiki/allowed/Preference.md"
    assert created["worker_id"].startswith("ses_")
    assert created["registration"]["parentID"] == root_id
    code, _ = request(
        owner,
        "/proposal",
        {
            "source": created["analysis"],
            "destination": "wiki/allowed/Project.md",
            "content": "{}",
        },
        descriptor["proposal_token"],
    )
    assert code == 403
    assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None


@pytest.mark.parametrize("attack", ["mode", "hardlink", "replace", "missing"])
def test_descriptor_lifetime_blocks_old_ingress_and_direct_core(
    service: tuple[WorkerRuntime, CaptureService],
    attack: str,
) -> None:
    runtime, owner = service
    _root, context = selected(runtime, owner)
    endpoint = owner.endpoint
    path = runtime.directory / "service-control/service-ingress.json"
    value = json.loads(path.read_text())["data"]
    scope = owner.authority.register_scope(str(runtime.project), mode="work-plan")
    owner.authority.register_grant(
        MemoryCaptureGrant(scope, ("wiki/allowed/Direct.md",))
    )
    source = owner.authority.bind_worker("synthetic-host", scope, str(runtime.project))
    prepared = owner.authority.prepare(
        source, Proposal("wiki/allowed/Direct.md", "Uncommitted fictional bytes")
    )
    if attack == "mode":
        path.chmod(0o644)
    elif attack == "hardlink":
        os.link(path, path.parent / "additional")
    elif attack == "replace":
        other = path.parent / "replacement"
        other.write_bytes(path.read_bytes())
        other.chmod(0o600)
        os.replace(other, path)
    else:
        path.rename(path.parent / "saved-descriptor")
    with closing(
        http.client.HTTPConnection(
            "127.0.0.1", int(endpoint.rsplit(":", 1)[1]), timeout=10
        )
    ) as client:
        client.request(
            "POST",
            "/control",
            json.dumps({"command": "off", "context": context.token}),
            {"Authorization": f"Bearer {value['control_token']}"},
        )
        response = client.getresponse()
        assert response.status == 403 and response.read() == b'{"status":"denied"}'
    with pytest.raises(CaptureDenied):
        owner.control(owner.control_capability, "off", context=context)
    with pytest.raises(CaptureDenied):
        owner.authority.commit(prepared)
    assert not (owner.read.vault / "wiki/allowed/Direct.md").exists()


def test_partial_headers_cannot_block_controls_or_bounded_close(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    _root, context = selected(runtime, owner)
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    with closing(
        socket.create_connection(
            ("127.0.0.1", int(owner.endpoint.rsplit(":", 1)[1])), timeout=8
        )
    ) as peer:
        peer.sendall(b"POST /control HTTP/1.1\r\nHost: localhost\r\nX-Partial:")
        started = time.monotonic()
        assert (
            request(
                owner,
                "/control",
                {"command": "off", "context": context.token},
                descriptor["control_token"],
            )[0]
            == 200
        )
        assert time.monotonic() - started < 6
    with closing(
        socket.create_connection(
            ("127.0.0.1", int(owner.endpoint.rsplit(":", 1)[1])), timeout=8
        )
    ) as peer:
        peer.sendall(b"POST /control HTTP/1.1\r\nX-Partial:")
        started = time.monotonic()
        owner.close()
        assert time.monotonic() - started < 3


def test_grantless_stale_context_cannot_enable_reused_native_id(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    deadline = Deadline.after(15)
    exported = runtime.api(
        f"/api/experimental/session/{root_id}/export", deadline=deadline
    )
    runtime.api(f"/api/session/{root_id}", method="DELETE", deadline=deadline)
    runtime.api("/api/experimental/session/import", exported, deadline=deadline)
    with pytest.raises(CaptureDenied):
        owner.enable(
            owner.control_capability,
            context,
            destinations=("wiki/allowed/Result.md",),
            mode="work-plan",
            deadline=deadline,
        )
    fresh = owner.observe(root_id, deadline)
    owner.enable(
        owner.control_capability,
        fresh,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=deadline,
    )
    assert owner.status(fresh, deadline)["capture"] is True


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
def test_scoped_evidence_and_complete_prompt_never_trim_oversize_input(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "Fictional bounded user evidence")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    prompt = owner.analysis_prompt(analysis, Deadline.after(15))
    assert "Fictional bounded user evidence" in prompt and len(prompt.encode()) <= 8192
    assert json.loads(prompt)["anchor"] == "wiki/allowed/Preference.md"
    completed(runtime, root_id, "x" * 9000)
    larger = owner.checkpoint(context, Deadline.after(15))
    assert larger is not None
    second = owner.create_analysis(context, larger.checkpoint_id, Deadline.after(15))
    with pytest.raises(CaptureDenied, match="durable input remains pending"):
        owner.analysis_prompt(second, Deadline.after(15))
    assert owner.inputs.inspect(larger.checkpoint_id).status == "checkpointed"
    evidence = owner.checkpoint_evidence(
        context, larger.checkpoint_id, Deadline.after(15)
    )
    assert "x" * 9000 in str(evidence)
    assert owner.inputs.inspect(larger.checkpoint_id).application_cursor == 0


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
def test_host_projection_decoder_never_issues_worker_confirmation_or_targets(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "Fictional preference support")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    change = PreferenceChange(
        "p-1",
        "writing",
        "Use short openings.",
        TaskFacts("writing"),
        (Evidence("Fictional interpreted preference."),),
    )
    plan = JobPlan(
        checkpoint.checkpoint_id,
        (PreferenceOperation(NoteRef("wiki/allowed/Preference.md"), change),),
    )
    canonical = canonical_job_payload(plan)
    decoded = owner.plan_from_projection(analysis, canonical)
    assert canonical_job_payload(decoded) == canonical
    assert isinstance(decoded.changes[0], PreferenceOperation)
    assert decoded.changes[0].confirmation is None
    mutated = json.loads(canonical)
    mutated["changes"][0]["destination"] = "wiki/other/Forged.md"
    with pytest.raises(CaptureDenied):
        owner.plan_from_projection(analysis, json.dumps(mutated, sort_keys=True))
    mutated = json.loads(canonical)
    mutated["grant"] = {"human": True}
    with pytest.raises(CaptureDenied):
        owner.plan_from_projection(analysis, json.dumps(mutated, sort_keys=True))
    assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None


@pytest.mark.parametrize("service", ["daily"], indirect=True)
def test_daily_projection_accepts_null_or_closed_follow_up_only(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "Plan a fictional coverage check.")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    outcome = DailyOutcome(
        "coverage-check",
        "Check coverage.",
        "planned",
        (Evidence("Plan a fictional coverage check."),),
        "fictional project",
    )
    for follow_up in (None, FollowUp("check-coverage", "Check coverage")):
        plan = JobPlan(
            checkpoint.checkpoint_id,
            (DailyChange(replace(outcome, follow_up=follow_up)),),
        )
        assert owner.plan_from_projection(analysis, canonical_job_payload(plan)) == plan

    malformed = json.loads(canonical_job_payload(plan))
    change = malformed["changes"][0]
    payload = json.loads(change["payload"])
    payload["follow_up"] = "Check coverage"
    change["payload"] = json.dumps(payload, sort_keys=True)
    with pytest.raises(CaptureDenied, match="Closed agent follow-up proposal required"):
        owner.plan_from_projection(analysis, json.dumps(malformed, sort_keys=True))
    assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None


@pytest.mark.parametrize("service", ["proof-all"], indirect=True)
def test_typed_projection_requires_serialized_domain_objects_and_exact_evidence(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "Plan a fictional documentation comparison.")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    plan = json.loads(_typed_capture_example())
    plan["logical_id"] = checkpoint.checkpoint_id
    finding, project = plan["changes"][1:]
    finding["destination"] = "wiki/allowed/Observation.md"
    project["destination"] = "dev/projects/Project.md"
    canonical = json.dumps(plan, sort_keys=True, ensure_ascii=False)
    assert (
        canonical_job_payload(owner.plan_from_projection(analysis, canonical))
        == canonical
    )

    for change in (finding, project):
        original = change["payload"]
        envelope = json.loads(original)
        envelope["canonical_payload"] = json.loads(envelope["canonical_payload"])
        change["payload"] = json.dumps(envelope, sort_keys=True)
        with pytest.raises(
            CaptureDenied, match="Proposal-only domain envelope required"
        ):
            owner.plan_from_projection(analysis, json.dumps(plan, sort_keys=True))

        envelope = json.loads(original)
        envelope["evidence"][0].update(citation=None, role="observation")
        change["payload"] = json.dumps(envelope, sort_keys=True)
        with pytest.raises(
            CaptureDenied, match="Completed canonical projection mismatch"
        ):
            owner.plan_from_projection(analysis, json.dumps(plan, sort_keys=True))
        change["payload"] = original
    assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None


@pytest.mark.parametrize("part", ["headers", "body"])
def test_slow_drip_cannot_reset_absolute_control_ingress_budget(
    service: tuple[WorkerRuntime, CaptureService],
    part: str,
) -> None:
    runtime, owner = service
    _root, context = selected(runtime, owner)
    descriptor = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]
    with closing(
        socket.create_connection(
            ("127.0.0.1", int(owner.endpoint.rsplit(":", 1)[1])), timeout=8
        )
    ) as peer:
        prefix = b"POST /control HTTP/1.1\r\nX-Drip: "
        if part == "body":
            prefix = (
                b"POST /control HTTP/1.1\r\nContent-Length: 1000\r\n"
                b"Authorization: Bearer "
                + descriptor["control_token"].encode()
                + b"\r\n\r\n"
            )
        peer.sendall(prefix)
        stopped = Event()

        def drip() -> None:
            while not stopped.wait(0.2):
                try:
                    peer.sendall(b"x")
                except OSError:
                    return

        producer = Thread(target=drip, daemon=True)
        producer.start()
        try:
            started = time.monotonic()
            assert (
                request(
                    owner,
                    "/control",
                    {"command": "off", "context": context.token},
                    descriptor["control_token"],
                )[0]
                == 200
            )
            assert time.monotonic() - started < 6
        finally:
            stopped.set()
            producer.join(timeout=1)
        assert not producer.is_alive()


def test_one_session_off_vetoes_second_context_admission_and_accepted_job(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, first = selected(runtime, owner)
    second = owner.observe(root_id, Deadline.after(15))
    owner.enable(
        owner.control_capability,
        second,
        destinations=("wiki/allowed/Result.md",),
        mode="work-plan",
        deadline=Deadline.after(15),
    )
    job_id = complete_job(runtime, owner, root_id, second)
    owner.control(owner.control_capability, "off", context=first)
    assert owner.status(second, Deadline.after(15))["capture"] is False
    completed(runtime, root_id, "Excluded session-off interval")
    with pytest.raises(CaptureDenied):
        owner.checkpoint(second, Deadline.after(15))
    with pytest.raises(CaptureDenied):
        owner.apply(second, job_id)
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
@pytest.mark.parametrize("mutation", ["role", "move"])
def test_session_off_stays_latched_across_lifecycle_and_fresh_read_context(
    service: tuple[WorkerRuntime, CaptureService],
    mutation: str,
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    old = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(old, Deadline.after(15))
    owner.control(owner.control_capability, "off", context=old)
    deadline = Deadline.after(15)
    if mutation == "role":
        runtime.api(
            f"/api/session/{root_id}/agent", {"agent": "build"}, deadline=deadline
        )
    else:
        sub = runtime.project / "subproject"
        sub.mkdir()
        runtime.api(
            f"/api/session/{root_id}/move", {"directory": str(sub)}, deadline=deadline
        )
        while True:
            root = runtime.api(f"/api/session/{root_id}", deadline=deadline)
            assert isinstance(root, dict)
            if root.get("location") == {"directory": str(sub)}:
                break
            time.sleep(min(0.02, deadline.remaining()))
    if mutation == "move":
        # Explicit synthetic reader permits this actual protected subproject only.
        owner._select_read = lambda origin: owner.read
    fresh = owner.observe(root_id, deadline)
    with pytest.raises(CaptureDenied, match="deliberate human resume"):
        owner.enable_configured(fresh, deadline)
    assert owner.status(fresh, deadline)["capture"] is False


@pytest.mark.parametrize("service", ["automatic"], indirect=True)
@pytest.mark.parametrize("mode", ["direct", "staged", "paused", "expired", "moved"])
def test_actual_preview_learns_provisional_proposal_and_consumes_empty_once(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    host_token = json.loads(
        (runtime.directory / "service-control/service-ingress.json").read_text()
    )["data"]["host_token"]
    source_note = owner.read.vault / "wiki/allowed/Source.md"
    (owner.read.vault / "AGENTS.md").write_text("# Fictional human safeguards\n")
    source_note.write_text("# Source\nFictional interpreted source preference.\n")
    source_revision = sha256(source_note.read_bytes()).hexdigest()
    for empty in (False, True):
        completed(runtime, root_id, "Actual fictional source for evidence analysis")
        checkpoint = owner.checkpoint(context, Deadline.after(15))
        assert checkpoint is not None
        analysis = owner.create_analysis(
            context, checkpoint.checkpoint_id, Deadline.after(15)
        )
        lookup = {
            "command": "analysis-acceptance",
            "context": context.token,
            "analysis": analysis.token,
        }
        assert request(owner, "/host", lookup, host_token)[0] == 403
        registration = owner.source_registration(analysis, Deadline.after(15))
        (runtime.directory / "origin-registry.json").write_text(
            json.dumps({analysis.session_id: registration})
        )

        def analyze(
            request: ProviderRequest, deadline: Deadline, *, empty: bool = empty
        ) -> ProviderReply:
            """Read actual host prompt rather than echo a pre-fixture-known plan."""
            deadline.remaining()
            user = json.loads(user_text(request))
            content = user["content"]
            if isinstance(content, list):
                content = "".join(
                    part.get("text", "")
                    for part in content
                    if part.get("type") == "text"
                )
            text = json.loads(content)
            if empty:
                canonical = EMPTY_ANALYSIS_PAYLOAD
            else:
                change = PreferenceChange(
                    "new-pref",
                    "writing",
                    "Prefer concise examples.",
                    TaskFacts("writing"),
                    (
                        Evidence(
                            "Fictional interpreted source preference.",
                            Citation(
                                NoteRef("wiki/allowed/Source.md"), 2, 2, source_revision
                            ),
                            "source",
                        ),
                    ),
                )
                canonical = canonical_job_payload(
                    JobPlan(
                        text["logical_id"],
                        (PreferenceOperation(NoteRef(text["anchor"]), change),),
                    )
                )
            return one_tool(
                "memory_propose", {"destination": text["anchor"], "content": canonical}
            )(request, deadline)

        prompt = owner.analysis_prompt(analysis, Deadline.after(15))
        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        owner.prompt_analysis(analysis, prompt, Deadline.after(15))
        wait_idle(runtime, analysis.session_id)
        original_context = owner.native._context
        reads = 0

        def read_context(
            session_id: str,
            deadline: Deadline,
            *,
            worker_id: str = analysis.session_id,
            read: Callable[
                [str, Deadline], list[dict[str, JSONValue]]
            ] = original_context,
        ) -> list[dict[str, JSONValue]]:
            """Count real context reads of the completed analysis worker."""
            nonlocal reads
            if session_id == worker_id:
                reads += 1
            return read(session_id, deadline)

        with monkeypatch.context() as patch:
            patch.setattr(owner.native, "_context", read_context)
            if mode == "direct" or empty:
                result = owner.complete_analysis(analysis, Deadline.after(15))
            else:
                command = {"command": "complete-analysis", "analysis": analysis.token}
                code, collection = request(
                    owner, "/host", {**command, "stage": "collect"}, host_token
                )
                assert code == 200 and isinstance(collection, dict)
                assert collection["status"] == "collected" and collection["job"] is None
                assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None
                assert request(owner, "/host", lookup, host_token) == (200, collection)
                if mode == "paused":
                    owner.control(owner.control_capability, "pause-all")
                    owner.control(owner.control_capability, "resume-all")
                    owner.enable_configured(context, Deadline.after(15))
                if mode == "expired":
                    stored = owner._collected_analyses[analysis.token]
                    owner._collected_analyses[analysis.token] = replace(
                        stored, expires=0
                    )
                if mode == "moved":
                    moved = runtime.project / "moved-after-collection"
                    moved.mkdir()
                    deadline = Deadline.after(3)
                    runtime.api(
                        f"/api/session/{root_id}/move",
                        {"directory": str(moved)},
                        deadline=deadline,
                    )
                    while True:
                        actual = runtime.api(
                            f"/api/session/{root_id}", deadline=deadline
                        )
                        if isinstance(actual, dict) and actual.get("location") == {
                            "directory": str(moved)
                        }:
                            break
                        time.sleep(min(0.02, deadline.remaining()))
                code, accepted = request(
                    owner, "/host", {**command, "stage": "accept"}, host_token
                )
                if mode in ("paused", "expired", "moved"):
                    if mode == "moved":
                        assert code == 200 and isinstance(accepted, dict)
                        assert accepted["status"] == "pending"
                    else:
                        assert code == 403
                    assert request(owner, "/host", lookup, host_token)[0] == 403
                    assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None
                    assert not (
                        owner.read.vault / "wiki/allowed/Preference.md"
                    ).exists()
                    return
                assert (
                    code == 200
                    and isinstance(accepted, dict)
                    and accepted["status"] == "accepted"
                )
                result = owner._analysis_acceptance(context, analysis)
        assert reads == 1
        with pytest.raises(CaptureDenied, match="consumed"):
            owner.complete_analysis(analysis, Deadline.after(15))
        if empty:
            assert result.status == "checked-no-change" and result.job is None
            assert request(owner, "/host", lookup, host_token)[0] == 403
            assert (
                owner.inputs.inspect(checkpoint.checkpoint_id).application_cursor == 0
            )
        else:
            assert (
                result.status == "accepted"
                and result.job is not None
                and result.job.job_id is not None
            )
            assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
            code, recovered = request(owner, "/host", lookup, host_token)
            assert code == 200 and isinstance(recovered, dict)
            assert recovered["checkpoint_id"] == checkpoint.checkpoint_id
            assert recovered["job"]["job_id"] == result.job.job_id
            assert recovered["job"]["cursor"] == 0
            unrelated = owner.observe(root_id, Deadline.after(15))
            assert (
                request(
                    owner, "/host", {**lookup, "context": unrelated.token}, host_token
                )[0]
                == 403
            )
            applied = owner.apply(context, result.job.job_id)
            assert applied.status == "applied"
            assert request(owner, "/host", lookup, host_token)[0] == 403
            assert (
                "provisional"
                in (owner.read.vault / "wiki/allowed/Preference.md").read_text()
            )


@pytest.mark.parametrize("service", ["span-automatic"], indirect=True)
def test_span_collection_failure_retains_input_and_retry_freezes_only_new_evidence(
    service: tuple[WorkerRuntime, CaptureService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Collector denial retains durable pending INPUT; duplicate ACK never recollects.

    service supplies actual native held compaction; monkeypatch injects one public
    collector transport failure. All other source/admission/deadline errors propagate.
    """
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    directive = "For future writing, always use plain language."
    completed(runtime, root_id, directive)
    old = owner.checkpoint(context, Deadline.after(15))
    assert old is not None
    completed(runtime, root_id, directive)
    runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
        ProviderReply(content="## Objective\n- Continue fictional task.\n")
    )
    runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
    deadline = Deadline.after(15)
    hook = runtime.directory / "span-hook.json"
    while not hook.exists():
        time.sleep(min(0.02, deadline.remaining()))
    rows = json.loads(hook.read_text())
    ids = tuple(row["id"] for row in rows)
    selectors = tuple(
        json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows
    )
    collect = owner.native.collect_span_host_evidence
    calls: list[tuple[NativeMessage, ...]] = []

    def collect_once(
        root: NativeRoot,
        span: NativeSpan,
        budget: Deadline,
        *,
        messages: tuple[NativeMessage, ...],
    ) -> NativeProofCollection:
        """Inject one bounded transport denial at the approved collector seam."""
        calls.append(messages)
        if len(calls) == 1:
            raise OSError("synthetic collector transport unavailable")
        return collect(root, span, budget, messages=messages)

    monkeypatch.setattr(owner.native, "collect_span_host_evidence", collect_once)
    try:
        with pytest.raises(OSError, match="transport unavailable"):
            owner.preloss_checkpoint(
                context, deadline, request_ids=ids, request_messages=selectors
            )
        pending = [
            checkpoint
            for checkpoint in owner.checkpoint_status(context, deadline)
            if checkpoint.checkpoint_id != old.checkpoint_id
        ]
        assert len(pending) == 1
        assert pending[0].durable and pending[0].status == "checkpointed"
        assert pending[0].job_id is None and pending[0].application_cursor == 0
        assert owner.inspect(context, deadline).jobs == ()
        assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
        admitted = owner.preloss_checkpoint(
            context, deadline, request_ids=ids, request_messages=selectors
        )
        repeated = owner.preloss_checkpoint(
            context, deadline, request_ids=ids, request_messages=selectors
        )
        assert admitted == repeated and len(calls) == 2
        assert calls[0] == calls[1]
        old_ids = {
            record["message_id"]
            for record in owner.checkpoint_evidence(
                context, old.checkpoint_id, deadline
            )
            if isinstance(record, dict)
        }
        assert not old_ids.intersection(message.message_id for message in calls[1])
        assert len([message for message in calls[1] if message.role == "user"]) == 1
    finally:
        (runtime.directory / "span-release").write_text("release")


@pytest.mark.parametrize("service", ["span-automatic"], indirect=True)
@pytest.mark.parametrize(
    "veto", ["off", "pause-all", "revoke", "reload-policy", "role", "source-drift"]
)
def test_span_collection_current_controls_deny_before_input_or_worker(
    service: tuple[WorkerRuntime, CaptureService],
    veto: str,
) -> None:
    """Held span cannot bypass current authority, native role or protected sources."""
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "For future writing, always use plain language.")
    runtime.scripts["Summarize only what the user"] = lambda request, deadline: (
        ProviderReply(content="## Objective\n- Continue fictional task.\n")
    )
    runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
    deadline = Deadline.after(15)
    hook = runtime.directory / "span-hook.json"
    while not hook.exists():
        time.sleep(min(0.02, deadline.remaining()))
    rows = json.loads(hook.read_text())
    try:
        if veto == "role":
            runtime.api(
                f"/api/session/{root_id}/agent", {"agent": "writer"}, deadline=deadline
            )
        elif veto == "source-drift":
            source = runtime.project / "gate-plugin/index.js"
            source.write_bytes(source.read_bytes() + b"\n ")
        else:
            owner.control(
                owner.control_capability,
                veto,
                context=context if veto in ("off", "revoke") else None,
            )
        with pytest.raises(CaptureDenied):
            owner.preloss_checkpoint(
                context,
                deadline,
                request_ids=tuple(row["id"] for row in rows),
                request_messages=tuple(
                    json.dumps(row, sort_keys=True, separators=(",", ":"))
                    for row in rows
                ),
            )
        if (runtime.directory / "service-state/inputs.json").exists():
            assert (
                json.loads(
                    (runtime.directory / "service-state/inputs.json").read_text()
                )["data"]["records"]
                == {}
            )
        assert not (owner.read.vault / "wiki/allowed/Preference.md").exists()
    finally:
        (runtime.directory / "span-release").write_text("release")


@pytest.mark.parametrize("service", ["span"], indirect=True)
def test_actual_first_textual_compaction_durable_span_and_opaque_continuity(
    service: tuple[WorkerRuntime, CaptureService],
) -> None:
    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Original typed fictional evidence before loss")
    before = owner.checkpoint(context, Deadline.after(15))
    assert before is not None

    def summarize(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        deadline.remaining()
        return ProviderReply(content="## Objective\n- Continue fictional task.\n")

    runtime.scripts["Summarize only what the user"] = summarize
    runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
    deadline = Deadline.after(15)
    hook = runtime.directory / "span-hook.json"
    while not hook.exists():
        time.sleep(min(0.02, deadline.remaining()))
    rows = json.loads(hook.read_text())
    ids = tuple(row["id"] for row in rows)
    messages = tuple(
        json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows
    )
    assert not any(
        "Summarize only what the user" in receipt.text
        for receipt in runtime.provider.receipts
    )
    try:
        admitted = owner.preloss_checkpoint(
            context, deadline, request_ids=ids, request_messages=messages
        )
        assert admitted.checkpoint.durable and admitted.checkpoint.job_id is None
        repeated = owner.preloss_checkpoint(
            context, deadline, request_ids=ids, request_messages=messages
        )
        assert repeated == admitted
        assert (runtime.directory / "service-state/inputs.json").exists()
        with pytest.raises(CaptureDenied):
            owner.inputs.verify_span_coverage(
                RootSpanCoverage(), cast(NativeSpan, object())
            )
    finally:
        (runtime.directory / "span-release").write_text("release")
    while True:
        rows = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        assert isinstance(rows, list)
        if (
            rows
            and isinstance(rows[0], dict)
            and rows[0].get("type") == "compaction"
            and rows[0].get("status") == "completed"
        ):
            break
        time.sleep(min(0.02, deadline.remaining()))
    assert rows[0]["summary"] == "## Objective\n- Continue fictional task.\n"
    owner.rebase_compacted(context, admitted, deadline)
    result = owner.checkpoint(context, deadline)
    if result is not None:
        assert owner.inputs.evidence(result.checkpoint_id) == ()
    owner.control(owner.control_capability, "off", context=context)
    with pytest.raises(CaptureDenied):
        owner.rebase_compacted(context, admitted, deadline)


@pytest.mark.parametrize("service", ["span"], indirect=True)
@pytest.mark.parametrize("mutation", ["remove", "strip-evidence"])
def test_actual_rebase_rejects_same_inode_lost_or_changed_durable_span(
    service: tuple[WorkerRuntime, CaptureService],
    mutation: str,
) -> None:
    from test_memory_checkpoints import rewrite_input

    runtime, owner = service
    root_id, context = selected(runtime, owner)
    completed(runtime, root_id, "Necessary original typed evidence before loss")

    def summary(_request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        deadline.remaining()
        return ProviderReply(content="## Objective\n- Continue fictional task.\n")

    runtime.scripts["Summarize only what the user"] = summary
    runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
    deadline = Deadline.after(15)
    hook = runtime.directory / "span-hook.json"
    while not hook.exists():
        time.sleep(min(0.02, deadline.remaining()))
    rows = json.loads(hook.read_text())
    try:
        admitted = owner.preloss_checkpoint(
            context,
            deadline,
            request_ids=tuple(row["id"] for row in rows),
            request_messages=tuple(
                json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows
            ),
        )
    finally:
        (runtime.directory / "span-release").write_text("release")
    while True:
        rows = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        assert isinstance(rows, list)
        if (
            rows
            and isinstance(rows[0], dict)
            and rows[0].get("type") == "compaction"
            and rows[0].get("status") == "completed"
        ):
            break
        time.sleep(min(0.02, deadline.remaining()))
    path = runtime.directory / "service-state/inputs.json"
    inode = path.stat().st_ino
    data = json.loads(path.read_text())["data"]
    key = admitted.checkpoint.checkpoint_id
    if mutation == "remove":
        del data["records"][key]
    else:
        data["records"][key]["messages"] = []
    rewrite_input(path, data)
    assert path.stat().st_ino == inode
    with pytest.raises(CaptureDenied, match="durable span"):
        owner.rebase_compacted(context, admitted, deadline)
    if mutation == "remove":
        with pytest.raises(CaptureDenied, match="Unknown input"):
            owner.inputs.inspect(key)
        assert owner.checkpoint_status(context, deadline) == ()
    else:
        assert owner.inputs.evidence(key) == ()
    assert not (owner.read.vault / "wiki/allowed/Result.md").exists()


@pytest.mark.parametrize("service", ["daily"], indirect=True)
@pytest.mark.parametrize("stage", ["planned", "completed"])
def test_actual_daily_route_planned_useful_outcome_and_missing_completion_proof(
    service: tuple[WorkerRuntime, CaptureService],
    stage: Literal["planned", "completed"],
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "Fictional next step for a scoped investigation")
    checkpoint = owner.checkpoint(context, Deadline.after(15))
    assert checkpoint is not None
    analysis = owner.create_analysis(
        context, checkpoint.checkpoint_id, Deadline.after(15)
    )
    outcome = DailyOutcome(
        "daily-1",
        "Investigate fictional retry behavior.",
        stage,
        (Evidence("The fictional investigation needs a next check."),),
        "synthetic-engine",
    )
    canonical = canonical_job_payload(
        JobPlan(checkpoint.checkpoint_id, (DailyChange(outcome),))
    )
    plan = owner.plan_from_projection(analysis, canonical)
    registration = owner.source_registration(analysis, Deadline.after(15))
    (runtime.directory / "origin-registry.json").write_text(
        json.dumps({analysis.session_id: registration})
    )
    target = f"dev/daily/{datetime.now(UTC).date().isoformat()}.md"
    runtime.scripts["daily-analysis"] = one_tool(
        "memory_propose", {"destination": target, "content": canonical}
    )
    owner.prompt_analysis(analysis, "daily-analysis", Deadline.after(15))
    wait_idle(runtime, analysis.session_id)
    if stage == "completed":
        with pytest.raises((CaptureDenied, ValueError)):
            owner.remember(analysis, plan, Deadline.after(15))
        assert not (owner.read.vault / target).exists()
        assert owner.inputs.inspect(checkpoint.checkpoint_id).job_id is None
    else:
        accepted = owner.remember(analysis, plan, Deadline.after(15))
        assert accepted.accepted and accepted.job_id is not None
        applied = owner.apply(context, accepted.job_id)
        assert applied.status == "applied" and applied.files[0].ref.path == target
        assert (
            "Investigate fictional retry behavior."
            in (owner.read.vault / target).read_text()
        )


@pytest.mark.parametrize("service", ["span-daily"], indirect=True)
@pytest.mark.parametrize("overlap", ["full", "partial", "oversize"])
def test_real_span_preparation_projects_only_new_evidence_and_never_blocks_successor(
    service: tuple[WorkerRuntime, CaptureService],
    overlap: str,
) -> None:
    runtime, owner = service
    root_id = text_field(runtime.create_root("plan"), "id")
    context = owner.observe(root_id, Deadline.after(15))
    owner.enable_configured(context, Deadline.after(15))
    completed(runtime, root_id, "OLD ordinary admitted evidence")
    prior = owner.checkpoint(context, Deadline.after(15))
    assert prior is not None
    if overlap != "full":
        completed(
            runtime,
            root_id,
            "NEW preloss marker "
            + ("x" * 9000 if overlap == "oversize" else "useful planned check"),
        )

    def summary(_request: ProviderRequest, deadline: Deadline) -> ProviderReply:
        deadline.remaining()
        return ProviderReply(content="## Objective\n- Continue fictional task.\n")

    runtime.scripts["Summarize only what the user"] = summary
    runtime.api(f"/api/session/{root_id}/compact", {}, deadline=Deadline.after(15))
    deadline = Deadline.after(20)
    hook = runtime.directory / "span-hook.json"
    while not hook.exists():
        time.sleep(min(0.02, deadline.remaining()))
    rows = json.loads(hook.read_text())
    before = len(runtime.provider.receipts)
    try:
        admitted = owner.preloss_checkpoint(
            context,
            deadline,
            request_ids=tuple(row["id"] for row in rows),
            request_messages=tuple(
                json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows
            ),
        )
        prepared = owner.prepare_analysis(
            context, admitted.checkpoint.checkpoint_id, deadline
        )
        descriptor = json.loads(
            (runtime.directory / "service-control/service-ingress.json").read_text()
        )["data"]
        command = {
            "command": "prepare-analysis",
            "context": context.token,
            "checkpoint_id": admitted.checkpoint.checkpoint_id,
        }
        code, response = request(owner, "/host", command, descriptor["host_token"])
        assert code == 200
        assert response == {
            "status": prepared.status,
            "checkpoint_id": admitted.checkpoint.checkpoint_id,
            "input_kind": prepared.input_kind,
            "in_flight": prepared.in_flight,
            "prior_input_refs": list(prepared.prior_input_refs),
            "reason": prepared.reason,
            **(
                {
                    "analysis": prepared.analysis.token,
                    "worker_id": prepared.analysis.session_id,
                    "anchor": prepared.anchor,
                    "registration": owner.source_registration(
                        prepared.analysis, deadline
                    ),
                }
                if prepared.analysis is not None
                else {}
            ),
        }
        assert request(
            owner,
            "/host",
            {**command, "prompt": "caller-selected"},
            descriptor["host_token"],
        ) == (403, {"status": "denied"})
        assert prepared.in_flight and prepared.input_kind == "native-preloss-span"
        assert prepared.prior_input_refs == (prior.checkpoint_id,)
        assert owner.inputs.inspect(prior.checkpoint_id).status == "checkpointed"
        assert (
            owner.inputs.inspect(admitted.checkpoint.checkpoint_id).status
            == "checkpointed"
        )
        full = owner.checkpoint_evidence(
            context, admitted.checkpoint.checkpoint_id, deadline
        )
        assert "OLD ordinary admitted evidence" in str(full)
        if overlap == "full":
            assert prepared.status == "covered-by-input" and prepared.analysis is None
        elif overlap == "oversize":
            assert prepared.status == "pending" and prepared.reason == "prompt-oversize"
            assert prepared.analysis is None and "x" * 9000 in str(full)
        else:
            assert prepared.status == "prepared" and prepared.analysis is not None
            prompt = owner.analysis_prompt(prepared.analysis, deadline)
            assert (
                "NEW preloss marker" in prompt
                and "OLD ordinary admitted evidence" not in prompt
            )
            assert json.loads(prompt)["source_state"] == "observed-unconfirmed"
            assert json.loads(prompt)["in_flight"] is True
        assert len(runtime.provider.receipts) == before
    finally:
        (runtime.directory / "span-release").write_text("release")
    while True:
        rows = runtime.api(f"/api/session/{root_id}/context", deadline=deadline)
        assert isinstance(rows, list)
        if (
            rows
            and isinstance(rows[0], dict)
            and rows[0].get("type") == "compaction"
            and rows[0].get("status") == "completed"
        ):
            break
        time.sleep(min(0.02, deadline.remaining()))
    owner.rebase_compacted(context, admitted, deadline)
    if overlap == "partial":
        assert prepared.analysis is not None
        analysis = prepared.analysis
        registration = owner.source_registration(analysis, Deadline.after(15))
        (runtime.directory / "origin-registry.json").write_text(
            json.dumps({analysis.session_id: registration})
        )

        def analyze(request: ProviderRequest, deadline: Deadline) -> ProviderReply:
            deadline.remaining()
            raw_user = json.loads(user_text(request))["content"]
            if isinstance(raw_user, list):
                raw_user = "".join(
                    part.get("text", "")
                    for part in raw_user
                    if part.get("type") == "text"
                )
            actual = json.loads(raw_user)
            evidence = json.dumps(actual["evidence"])
            assert (
                "NEW preloss marker" in evidence
                and "OLD ordinary admitted evidence" not in evidence
            )
            assert (
                actual["in_flight"] is True
                and actual["source_state"] == "observed-unconfirmed"
            )
            proposal = DailyOutcome(
                "new-span-planned",
                "Plan a check of the NEW preloss marker.",
                "planned",
                (Evidence("NEW preloss marker supports a planned check only."),),
                "fictional-preloss",
            )
            canonical = canonical_job_payload(
                JobPlan(actual["logical_id"], (DailyChange(proposal),))
            )
            return one_tool(
                "memory_propose",
                {"destination": actual["anchor"], "content": canonical},
            )(request, deadline)

        runtime.scripts["evidenced-memory-proposal-v1"] = analyze
        owner.prompt_analysis(
            analysis,
            owner.analysis_prompt(analysis, Deadline.after(15)),
            Deadline.after(15),
        )
        wait_idle(runtime, analysis.session_id)
        accepted = owner.complete_analysis(analysis, Deadline.after(15))
        assert (
            accepted.status == "accepted"
            and accepted.job is not None
            and accepted.job.job_id is not None
        )
        assert owner.apply(context, accepted.job.job_id).status == "applied"
        note = owner.read.vault / prepared.anchor
        assert note.read_text().count("Plan a check of the NEW preloss marker.") == 1
        assert "OLD ordinary admitted evidence" not in note.read_text()
    completed(runtime, root_id, "LATER bounded ordinary successor")
    later = owner.checkpoint(context, Deadline.after(15))
    assert later is not None
    successor = owner.prepare_analysis(context, later.checkpoint_id, Deadline.after(15))
    assert successor.status == "prepared" and successor.analysis is not None
    assert "LATER bounded ordinary successor" in owner.analysis_prompt(
        successor.analysis, Deadline.after(15)
    )
    assert owner.inputs.inspect(
        admitted.checkpoint.checkpoint_id
    ).application_cursor == (1 if overlap == "partial" else 0)
