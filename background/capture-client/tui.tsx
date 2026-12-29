import {
  CliRenderEvents,
  BoxRenderable,
  RendererControlState,
  OptimizedBuffer,
  Renderable,
  RGBA,
  type CliRenderer,
  type CliRendererFrameEvent,
  type ScrollBoxRenderable,
  type TextRenderable,
} from "@opentui/core"
import { Plugin } from "@opencode/plugin/tui"
import { Index, Show, createEffect, createRoot, createSignal, onCleanup } from "solid-js"
import { useKeyboard, type JSX } from "@opentui/solid"
import { lstat, readFile, realpath, readlink, stat, open, type FileHandle } from "node:fs/promises"
import { constants, type BigIntStats } from "node:fs"
import { dirname, isAbsolute } from "node:path"
import { fileURLToPath } from "node:url"
import { request } from "node:http"
import { createHash } from "node:crypto"

const foreground = RGBA.fromHex("#ffffff")
const background = RGBA.fromHex("#000000")
const graphemes = new Intl.Segmenter("en", {granularity: "grapheme"})

/** Literal, no-wrap production rows. retain receives native nodes, then [] on disposal.
 * summary is unchanged prepared text; width is the actual panel width.
 * Returns JSX only. Mounting rows does not establish delivery or read authority.
 */
export function LiteralDigestRows(props: {
  readonly summary: string
  readonly width: number
  readonly retain: (rows: readonly TextRenderable[]) => void
}): JSX.Element {
  const rows: TextRenderable[] = []
  onCleanup(() => props.retain([]))
  return <box width={props.width} flexDirection="column" flexShrink={0}>
    <Index each={props.summary.split("\n")}>
      {(literal, index) => <text
        ref={(row: TextRenderable) => { rows[index] = row; props.retain(rows.slice()) }}
        content={literal()} width={props.width} height={1} flexShrink={0}
        wrapMode="none" truncate={false} selectable={false}
        fg="#ffffff" bg="#000000" attributes={0}
      />}
    </Index>
  </box>
}

/** Register literal content in the actual SDK session.panel slot.
 * read supplies informational prepared root/text, never authenticated authorization.
 * retain receives the panel's real rows. registerCommands mounts commands in the
 * visible review. Returns SDK cleanup; selector errors propagate.
 * A protected client protocol must separately bind selection and connection generations.
 */
export function registerDigestPanel(
  ctx: Plugin.Context,
  read: () => {readonly root: string; readonly summary: string} | undefined,
  retain: (rows: readonly TextRenderable[]) => void,
  registerCommands: (sessionID: string) => void,
): () => void {
  return ctx.ui.slot({
    append: "session.panel",
    render: (input) => {
      const selected = () => {
        const prepared = read()
        const route = ctx.ui.router.current()
        if (!prepared || input.name !== "work-memory-digest" || route.type !== "session" ||
          route.sessionID !== input.sessionID || ctx.data.session.root(route.sessionID) !== prepared.root ||
          (ctx.ui.tabs.enabled() && !ctx.ui.tabs.list().some((tab) => tab.active && tab.sessionID === prepared.root))) return undefined
        return prepared.summary
      }
      return <Show when={selected()} keyed>
        {(summary) => {
          registerCommands(input.sessionID)
          return <LiteralDigestRows summary={summary} width={input.width} retain={retain} />
        }}
      </Show>
    },
  })
}

/** Compare the exact literal rows at their final native cell rectangles.
 * Parameters are the live renderer, retained text nodes and unchanged summary.
 * Optional onDenial reports a safe local stage only; it cannot authorize delivery.
 * Returns false for clipping, hidden ancestors, changed text or native failures.
 * This cell predicate alone is NOT terminal delivery or service authorization.
 */
export function verifyLiteralCells(
  renderer: CliRenderer,
  rows: readonly TextRenderable[],
  summary: string,
  onDenial?: (stage: string) => void,
): boolean {
  const deny = (stage: string) => { onDenial?.(stage); return false }
  if (!summary || /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u.test(summary)) return false
  const literals = summary.split("\n")
  if (rows.length !== literals.length || renderer.isDestroyed) return false
  try {
    const lines = renderer.currentRenderBuffer.getSpanLines()
    for (const [index, row] of rows.entries()) {
      const literal = literals[index]
      if (row.plainText !== literal || row.wrapMode !== "none" || row.truncate ||
        row.scrollX !== 0 || row.scrollY !== 0 || row.height !== 1 || row.width < 1 ||
        row.fg.intent !== "rgb" || row.bg.intent !== "rgb" ||
        !row.fg.equals(foreground) || !row.bg.equals(background) || row.attributes !== 0) return deny("row-properties")
      const x = row.screenX
      const y = row.screenY
      const width = row.width
      if (index > 0 && (x !== rows[0].screenX || width !== rows[0].width ||
        y !== rows[0].screenY + index)) return false
      if (![x, y, width].every(Number.isInteger) || x < 0 || y < 0 ||
        x + width > renderer.width || y + 1 > renderer.height) return deny("viewport")
      let attached = false
      const ancestors = new Set<Renderable>()
      for (let node: Renderable | null = row; node; node = node.parent) {
        ancestors.add(node)
        if (!node.visible || node.opacity !== 1 || node.isDestroyed) return deny("ancestor-visibility")
        if (node === renderer.root) attached = true
        // Conservative full-fit rule also rejects coincidentally matching clipped cells.
        if (node.overflow === "hidden" && (x < node.screenX || y < node.screenY ||
          x + width > node.screenX + node.width || y + 1 > node.screenY + node.height)) return deny("ancestor-clip")
      }
      if (!attached) return deny("detached")
      const overlaps = (node: Renderable): boolean => {
        if (!node.visible || node.opacity <= 0 || node.isDestroyed) return false
        // Box.ts:316-319 proves this exact built-in's body does not paint. Still
        // traverse children; subclasses and custom paint hooks remain unknown.
        const layoutOnly = node instanceof BoxRenderable && node.constructor === BoxRenderable &&
          (node.border === false || (Array.isArray(node.border) && node.border.length === 0)) &&
          (!node.shouldFill || node.backgroundColor.a === 0) && !node.renderBefore && !node.renderAfter
        if (!ancestors.has(node) && node.screenX < x + width &&
          node.screenX + node.width > x && node.screenY < y + 1 &&
          node.screenY + node.height > y && !layoutOnly) return true
        return node.getChildren().some((child) => child instanceof Renderable && overlaps(child))
      }
      // Deny even identical-text overlays and harmless unrelated overlapping boxes.
      if (overlaps(renderer.root)) return deny("overlap")
      const expected = OptimizedBuffer.create(width, 1, renderer.widthMethod, {owner: renderer.nativeScene})
      try {
        const cellWidth = (text: string) => {
          const encoded = expected.encodeUnicode(text)
          try { return encoded.data.reduce((total, item) => total + item.width, 0) }
          finally { expected.freeUnicode(encoded) }
        }
        const columns = cellWidth(literal)
        if (columns > width) return false
        const inspectedColumns = columns || width
        let cursor = 0
        let observed = ""
        for (const span of lines[y].spans) {
          let spanColumns = 0
          for (const {segment} of graphemes.segment(span.text)) {
            const size = cellWidth(segment)
            if (size < 1) return false
            if (cursor < x + inspectedColumns && cursor + size > x) {
              if (cursor < x || cursor + size > x + inspectedColumns ||
                (columns > 0 && (span.attributes !== 0 ||
                !span.bg.equals(background) || !span.fg.equals(foreground)))) return deny("cell-style")
              observed += segment
            }
            cursor += size
            spanColumns += size
          }
          // Reject unmodelled native continuation/width behavior rather than guess.
          if (spanColumns !== span.width) return deny("span-width")
        }
        if (observed !== (columns ? literal : " ".repeat(width))) return deny("literal-text")
      } finally {
        expected.destroy()
      }
    }
    return true
  } catch {
    // A stale lease/native failure is denial, never a positive observation.
    return deny("native-buffer")
  }
}

/** Informational client-local selection. This is not authenticated read authority. */
export interface DisplayReadContext {
  readonly root: string
  readonly session: string
  readonly selected: boolean
  readonly generation: number
  readonly connected: boolean
  readonly summary: string
  readonly rows: readonly TextRenderable[]
  /** Optional local channel fence, never sent as service authority. */
  readonly connectionEpoch?: number
}

/** Local host-write observation only, never a RootDeliveryReceipt or human-read claim. */
export interface FrameWriteObservation {
  readonly frameId: number
  readonly root: string
  readonly session: string
  readonly generation: number
  readonly summary: string
  /** Copied local channel fence. Does not authorize a service receipt. */
  readonly connectionEpoch?: number
  /** ISO host time when successful FRAME endpoint and exact cells were observed. */
  readonly presentationObservedAt: string
  /** ISO host time when the associated native output drain subsequently succeeded. */
  readonly outputSettledAt: string
}

interface PendingFrame {
  readonly frameId: number
  readonly epoch: number
  readonly signature: string
  readonly rows: readonly TextRenderable[]
  readonly positions: readonly (readonly [number, number])[]
  readonly before: readonly (readonly number[])[]
}

function sourcePositions(renderer: CliRenderer, context: DisplayReadContext): readonly (readonly [number, number])[] {
  const literals = context.summary.split("\n")
  if (literals.length !== context.rows.length) throw new Error("Incomplete source rows")
  const positions: [number, number][] = []
  const measurement = OptimizedBuffer.create(1, 1, renderer.widthMethod, {owner: renderer.nativeScene})
  try {
    context.rows.forEach((row, index) => {
      // Blank source lines retain a whole blank row in the deterministic map.
      const encoded = measurement.encodeUnicode(literals[index] || " ".repeat(row.width))
      let offset = 0
      try {
        for (const unit of encoded.data) {
          if (unit.width < 1) throw new Error("Unsupported source width")
          positions.push([row.screenX + offset, row.screenY])
          offset += unit.width
        }
      } finally { measurement.freeUnicode(encoded) }
      if (offset > row.width) throw new Error("Source does not fit")
    })
    return positions
  } finally { measurement.destroy() }
}

function copySourceCells(renderer: CliRenderer, positions: readonly (readonly [number, number])[]): readonly (readonly number[])[] {
  return renderer.currentRenderBuffer.withBuffers((cells) => positions.map(([x, y]) => {
    if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= cells.width || y >= cells.height) {
      throw new Error("Source outside final viewport")
    }
    const index = y * cells.width + x
    // Copy within the lease. Char tokens are compared as opaque identifiers only;
    // final literal Unicode is independently resolved by the native span API.
    return [cells.char[index], cells.attributes[index],
      ...cells.fg.slice(index * 4, index * 4 + 4), ...cells.bg.slice(index * 4, index * 4 + 4)]
  }))
}

/** Observe real FRAME events and drained native stdout without service ACK authority.
 * read must return current native selection and channel lifetime, not cached JSON.
 * written receives an immutable historical write event, not current visual state.
 * Native 0.8 FRAME follows successful whenPresented/frame byte-endpoint completion.
 * Final cell/selection checks at FRAME qualify that success; idle adds output drain.
 * Later UI changes do not erase that already completed frame's historical event.
 * Neither these timestamps nor written authorize cadence or record server ACK time.
 * deadlineMs is a denial deadline, not a paint-delay heuristic.
 * Constructor throws RangeError for nonfinite, nonpositive or >5000 deadlineMs.
 * Native registration errors propagate after attempted release of all acquisitions.
 * Unacknowledged releases throw ClientCleanupUncertain and prohibit replacement.
 */
export class FrameDeliveryObserver {
  private focus: "unknown" | "focused" | "blurred" = "unknown"
  private epoch = 0
  private disposed = false
  private cleanupUncertain = false
  private lastFrame = -1
  private pending: PendingFrame | undefined
  private completed: FrameWriteObservation | undefined
  private diagnostic = "no-frame"
  private readonly stage = () => {
    try {
      const current = this.read()
      this.pending = undefined
      if (this.eligible() && current?.selected && current.connected && current.root) {
        const positions = sourcePositions(this.renderer, current)
        this.pending = {frameId: this.renderer.frameId, epoch: this.epoch,
          signature: this.signature(current), rows: current.rows.slice(), positions,
          before: copySourceCells(this.renderer, positions)}
      }
    } catch { this.invalidate() }
  }
  private readonly handlers: readonly (readonly [
    CliRenderEvents, (() => void) | ((event: CliRendererFrameEvent) => void),
  ])[]

  constructor(
    private readonly renderer: CliRenderer,
    private readonly read: () => DisplayReadContext | undefined,
    private readonly written: (observation: FrameWriteObservation) => void,
    private readonly deadlineMs = 500,
  ) {
    if (!Number.isFinite(deadlineMs) || deadlineMs <= 0 || deadlineMs > 5000) {
      throw new RangeError("native output deadline must be within 1..5000 ms")
    }
    this.handlers = [
      [CliRenderEvents.FOCUS, () => { this.focus = "focused"; this.invalidate() }],
      [CliRenderEvents.BLUR, () => { this.focus = "blurred"; this.invalidate() }],
      [CliRenderEvents.RESIZE, () => this.invalidate()],
      [CliRenderEvents.DESTROY, () => {
        // Preserve release failure for controller teardown without throwing into
        // the native event dispatcher. It cannot become an effective settlement.
        try { this.dispose() } catch {}
      }],
      [CliRenderEvents.RENDER_ERROR, () => this.invalidate()],
      [CliRenderEvents.FRAME, (event: CliRendererFrameEvent) => { void this.frame(event) }],
    ]
    const acquired: typeof this.handlers[number][] = []
    let hookAttempted = false
    try {
      for (const entry of this.handlers) {
        acquired.push(entry); renderer.on(entry[0], entry[1])
      }
      // This public pre-commit hook captures identity only, NOT final cells or delivery.
      hookAttempted = true
      renderer.addPostProcessFn(this.stage)
    } catch (error) {
      this.disposed = true
      this.invalidate()
      let uncertain = false
      for (const [event, handler] of acquired.reverse()) {
        try { renderer.off(event, handler) } catch { uncertain = true }
      }
      if (hookAttempted) {
        try { renderer.removePostProcessFn(this.stage) } catch { uncertain = true }
      }
      if (uncertain) throw new ClientCleanupUncertain("Native observer cleanup uncertain")
      throw error
    }
  }

  /** Most recently verified historical frame. Later UI changes do not erase it. */
  get lastObservation(): FrameWriteObservation | undefined { return this.completed }

  /** Safe local denial stage, not a receipt or authorization assertion. */
  get denialStage(): string { return this.diagnostic }

  /** Invalidate pre-write candidates, never an already verified historical event. */
  invalidate(): void { this.epoch++; this.pending = undefined }

  /** Attempt every listener/hook release and invalidate pending observations.
   * Takes no arguments; returns void on acknowledged removal. Throws
   * ClientCleanupUncertain on any release failure, including on repeated calls
   * after uncertain disposal. Disposal does not promise successful SDK removal.
   */
  dispose(): void {
    if (this.disposed) {
      if (this.cleanupUncertain) throw new ClientCleanupUncertain("Native observer cleanup uncertain")
      return
    }
    this.disposed = true
    this.invalidate()
    let uncertain = false
    for (const [event, handler] of this.handlers) {
      try { this.renderer.off(event, handler) } catch { uncertain = true }
    }
    try { this.renderer.removePostProcessFn(this.stage) } catch { uncertain = true }
    this.cleanupUncertain = uncertain
    if (uncertain) throw new ClientCleanupUncertain("Native observer cleanup uncertain")
  }

  private eligible(): boolean {
    const renderer = this.renderer
    const driver = renderer.nativeScene.driver
    return !this.disposed && this.focus === "focused" && !renderer.isDestroyed &&
      renderer.controlState !== RendererControlState.EXPLICIT_SUSPENDED &&
      renderer.screenMode === "alternate-screen" && process.stdin.isTTY === true &&
      process.stdout.isTTY === true && driver.usesOutput(process.stdout) &&
      !driver.disposed && !driver.error && !process.env.SSH_CONNECTION &&
      !process.env.SSH_TTY && !process.env.TMUX && !process.env.STY &&
      !/^(screen|tmux)/u.test(process.env.TERM ?? "")
  }

  private signature(context: DisplayReadContext): string {
    return JSON.stringify([context.root, context.session, context.selected,
      context.generation, context.connected, context.connectionEpoch, context.summary, this.renderer.width,
      this.renderer.height, this.renderer.terminalWidth, this.renderer.terminalHeight,
      ...context.rows.map((row) => [row.id, row.screenX, row.screenY, row.width, row.height])])
  }

  private async frame(event: CliRendererFrameEvent): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      this.diagnostic = "frame-eligibility"
      if (event.frameId !== this.renderer.frameId || event.frameId <= this.lastFrame || !this.eligible()) return
      const pending = this.pending
      this.pending = undefined
      const context = this.read()
      this.diagnostic = "frame-scope"
      if (!pending || pending.frameId !== event.frameId || pending.epoch !== this.epoch ||
        !context?.selected || !context.connected || !context.root ||
        this.signature(context) !== pending.signature ||
        pending.rows.some((row, index) => row !== context.rows[index])) return
      this.diagnostic = "final-cells"
      if (!verifyLiteralCells(this.renderer, context.rows, context.summary)) return
      // Native renderer.zig:2477-2639 visits each cell once. Without force it
      // skips an equal char/style/attribute cell; each changed printable starter
      // emits its real UTF-8 bytes. Continuations have no separate bytes, so the
      // source map tests starters rather than inventing character tokens.
      const cellsUpdated = this.renderer.getNativeStats().cellsUpdated
      const after = copySourceCells(this.renderer, pending.positions)
      const allSourceChanged = after.length > 0 && after.every((cell, index) =>
        cell.some((value, plane) => value !== pending.before[index][plane]))
      // Exactly W*H, not merely >0, proves EVERY native cell was emitted/covered
      // by this successful frame (including wide-glyph continuation accounting).
      const fullFrame = cellsUpdated === this.renderer.width * this.renderer.height
      this.diagnostic = "digest-write-coverage"
      if (!Number.isInteger(cellsUpdated) || cellsUpdated <= 0 || (!fullFrame && !allSourceChanged)) return
      // Source: presentNativeScene awaits whenPresented for Pending; FRAME follows
      // only rendered status. Native completed_bytes reaches this frame_end_offset.
      // Copy the exact qualified event now, before any unrelated later UI changes.
      const presented = {frameId: event.frameId, root: context.root,
        session: context.session, generation: context.generation, summary: context.summary,
        connectionEpoch: context.connectionEpoch,
        presentationObservedAt: new Date().toISOString()}
      const driver = this.renderer.nativeScene.driver
      this.diagnostic = "drain"
      await Promise.race([
        driver.idle(),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("native output deadline exceeded")), this.deadlineMs)
        }),
      ])
      if (driver !== this.renderer.nativeScene.driver || driver.error) return
      this.lastFrame = Math.max(this.lastFrame, event.frameId)
      const completed = Object.freeze({...presented, outputSettledAt: new Date().toISOString()})
      if (!this.completed || this.completed.frameId < completed.frameId) this.completed = completed
      this.diagnostic = "completed"
      // No new live-selection test: the SAME frame endpoint was already complete at
      // FRAME. Current service read/routing/backlog/date still gate receipt acceptance.
      this.written(completed)
    } catch {
      this.invalidate()
    } finally {
      if (timer !== undefined) clearTimeout(timer)
    }
  }
}

type ObjectValue = Record<string, unknown>

function topicLiteral(value: string): string {
  return value.replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu,
    (character) => "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"))
}

function topicMessage(status: unknown): string {
  switch (status) {
    case "no-topic-suggestion": return "No suitable excerpt in the latest saved reply."
    case "ambiguous-topic": return "More than one topic matches. No note selected."
    case "already-retained": return "This finding is already in the topic note."
    case "unmanaged-topic": case "outside-topic-zone": case "unrelated-topic-target":
      return "The matching note cannot be updated by this workflow."
    case "capture-authority-unavailable": return "Capture is off or paused. No note saved."
    case "topic-source-changed": case "topic-destination-changed": case "invalid-topic-approval":
      return "The review is stale. Open Suggest topic note again."
    case "topic-too-large": return "The topic note has reached its size limit."
    default: return "No topic note was saved."
  }
}

function WorkMemoryDialog(props: {
  readonly title: string
  readonly detail: string
  readonly height: number
  readonly approve?: () => void
  readonly approveLabel?: string
  readonly dismiss: () => void
}): JSX.Element {
  let scroll: ScrollBoxRenderable | undefined
  useKeyboard((event) => {
    if (event.defaultPrevented) return
    if (!event.ctrl && !event.meta && !event.shift && event.name === "a" && props.approve) {
      event.preventDefault()
      event.stopPropagation()
      props.approve()
    }
    if (event.name === "pageup") scroll?.scrollBy(-props.height)
    if (event.name === "pagedown") scroll?.scrollBy(props.height)
    if (event.name === "up" || event.name === "k") scroll?.scrollBy(-1)
    if (event.name === "down" || event.name === "j") scroll?.scrollBy(1)
  })
  return <box flexDirection="column" paddingX={2} paddingBottom={1} gap={1}>
    <text content={props.title} fg="#ffffff" />
    <scrollbox height={props.height} ref={(value: ScrollBoxRenderable) => { scroll = value }}>
      <box flexDirection="column" width="100%">
        <Index each={props.detail.split("\n")}>
          {(line) => <text content={line() || " "} wrapMode="char" flexShrink={0} fg="#ffffff" />}
        </Index>
      </box>
    </scrollbox>
    <box flexDirection="row" gap={3}>
      <text content="[J/K] Scroll" fg="#ffffff" />
      <Show when={props.approve}>
        {(approve) => <text content={props.approveLabel ?? "[A] Approve"} fg="#ffffff" onMouseUp={(event) => {
          if (event.button !== 0) return
          event.stopPropagation()
          approve()()
        }} />}
      </Show>
      <text content="[Esc] Dismiss" fg="#ffffff" onMouseUp={(event) => {
        if (event.button !== 0) return
        event.stopPropagation()
        props.dismiss()
      }} />
    </box>
  </box>
}

function object(value: unknown): ObjectValue {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid client object")
  return value as ObjectValue
}

function text(value: unknown): string {
  if (typeof value !== "string" || !value || value.length > 8192) throw new Error("Invalid client text")
  return value
}

function capturePaths(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 5) throw new Error("Invalid capture paths")
  return value.map((value: unknown) => {
    const path = text(value)
    if (!/^(dev|wiki)\//u.test(path) || /[\r\n\\]/u.test(path)) {
      throw new Error("Invalid capture path")
    }
    return topicLiteral(path)
  })
}

function captureResultLabel(value: unknown): string {
  const result = object(value)
  switch (result.status) {
    case "off": return "Capture result: Off"
    case "waiting": return "Capture result: Waiting for a turn"
    case "no-change": return "Capture result: No change"
    case "applied": {
      const paths = capturePaths(result.paths)
      if (!paths.length) throw new Error("Missing capture receipt paths")
      return `Capture result: Applied - ${paths.join(", ")}`
    }
    case "pending": {
      switch (result.reason) {
        case "proposal-rejected": return "Capture result: Pending - proposal rejected"
        case "timed-out": return "Capture result: Pending - capture timed out"
        case "analysis-failed": return "Capture result: Pending - analysis failed"
        case "not-applied": return "Capture result: Pending - accepted changes not fully applied"
        case "awaiting-acceptance": return "Capture result: Pending - no accepted proposal yet"
      }
    }
  }
  throw new Error("Invalid capture result")
}

function captureProgress(value: unknown) {
  const job = object(value)
  const id = text(job.job_id)
  const saved = capturePaths(job.saved)
  const remaining = capturePaths(job.remaining)
  if (!/^[a-f0-9]{64}$/u.test(id) || !(saved.length + remaining.length) || saved.length + remaining.length > 5) {
    throw new ClientResponseUncertain("Invalid capture progress")
  }
  return {id, saved, remaining,
    detail: `Job ${id}\nSaved: ${saved.join(", ") || "none"}\nRemaining: ${remaining.join(", ") || "none"}`}
}

export function pendingCaptureJobs(result: ObjectValue) {
  if (result.status !== "listed" || typeof result.paused !== "boolean" || !Array.isArray(result.jobs)) {
    throw new ClientResponseUncertain("Invalid pending capture list")
  }
  const jobs = result.jobs.map((value: unknown) => {
    const job = captureProgress(value)
    if (!job.remaining.length) throw new ClientResponseUncertain("No remaining capture paths")
    return job
  })
  return {paused: result.paused, jobs}
}

function captureRetryDenial(reason: unknown): string {
  switch (reason) {
    case "paused": return "Capture is paused. Resume capture before retrying."
    case "outside-grant": return "The current capture grant does not cover every remaining path."
    case "original-control-off": return "Capture authorization for the original job is off or no longer valid."
    case "already-applied": return "This job has no remaining files."
    case "stale-confirmation": return "The retry preview is no longer current. Open a fresh preview."
    default: return "Retry unavailable. Reopen Pending capture jobs to check its progress."
  }
}

function integer(value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) throw new Error("Invalid client counter")
  return value as number
}

/** A complete contract-defined denial stops recovery; it cannot authorize a reset. */
class ClientCommandDenied extends Error {}

/** Unknown response/sequence outcome, never evidence of durable acceptance. */
class ClientResponseUncertain extends Error {}

/** Owned SDK resources may remain; another controller on this renderer is unsafe. */
class ClientCleanupUncertain extends Error {}

/** No safe ordered-command window, not proof the server slot has expired. */
class ClientLeaseBoundary extends Error {
  constructor(readonly renewAfter: number) { super("Client lease renewal boundary") }
}

const clientTransportDeadlineMs = 3000

const candidateFamily = "opencode-2.2.7-opentui-0.8.1"
const candidateExecutableDigest = "589253d36810f21217edd51545cd435b328cdc3cf4f451fbe0cce6f88afcf5e1"
const candidateExecutableBytes = 258848944
const previousFamily = "opencode-2.4.3-opentui-0.9.9"
const previousExecutableDigest = "a96b460eb050b92ae49ab6598d6652790870c8e211c325ad907f89ebd54ea184"
const previousExecutableBytes = 275695792
const installedFamily = "opencode-2.4.4-opentui-0.9.12"
const installedExecutableDigest = "fcd03c183ab007679b84b4d0ade27cc8d71c009db5a1f5f306c87b2380c0bb40"
const installedExecutableBytes = 266795184

const runtimes = {
  "2.2.7": {family: candidateFamily, digest: candidateExecutableDigest, size: candidateExecutableBytes},
  "2.4.3": {family: previousFamily, digest: previousExecutableDigest, size: previousExecutableBytes},
  "2.4.4": {family: installedFamily, digest: installedExecutableDigest, size: installedExecutableBytes},
} as const

export function supportsRuntime(version: string): version is keyof typeof runtimes {
  return Object.hasOwn(runtimes, version)
}

type RuntimePin = typeof runtimes[keyof typeof runtimes]

/** Real monotonic verification time in ms, independent of the controller lease clock.
 * Returns elapsed host time only, never permission or a renewed lease.
 */
function profileNow(): number { return Number(process.hrtime.bigint()) / 1000000 }

function profileDeadline(deadline: number): void {
  if (profileNow() >= deadline) throw new Error("Candidate runtime check deadline")
}

function fileIdentity(value: BigIntStats): string {
  return [value.dev, value.ino, value.size, value.mtimeNs, value.ctimeNs,
    value.mode, value.uid, value.nlink].join(":")
}

function parentIdentity(value: BigIntStats): string {
  return [value.dev, value.ino, value.mode, value.uid].join(":")
}

async function boundedProfileRead(path: string, limit: number, deadline: number): Promise<Buffer> {
  profileDeadline(deadline)
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW)
  try {
    const bytes = Buffer.alloc(limit + 1)
    let size = 0
    while (size <= limit) {
      profileDeadline(deadline)
      const read = await file.read(bytes, size, bytes.length - size, null)
      profileDeadline(deadline)
      if (!read.bytesRead) break
      size += read.bytesRead
    }
    if (size > limit) throw new Error("Candidate runtime input bound")
    return bytes.subarray(0, size)
  } finally { await file.close() }
}

/** Mandatory normal-host whole-binary/default-loader attestation.
 * create reads the fixed independently source-pinned bootstrap, not the descriptor.
 * check compares current identity with the cold digest, never rehashes implicitly.
 * No loaded-component getter, isolation, grant or delivery authority is claimed.
 */
class CandidateClientRuntime {
  private invalidated = false
  private constructor(
    private readonly directory: string,
    readonly familyRevision: string,
    readonly pin: RuntimePin,
    private readonly executable: string,
    private readonly held: FileHandle,
    private readonly bootstrapIdentity: string,
    private readonly bootstrapRevision: string,
    private readonly executableIdentity: string,
    private readonly processIdentity: string,
    private readonly verifierIdentity: string,
  ) {}

  private static async bootstrap(directory: string, deadline: number): Promise<{
    readonly bytes: Buffer; readonly identity: string
  }> {
    const path = directory + "/client-runtime-bootstrap.json"
    profileDeadline(deadline)
    const parent = await lstat(directory, {bigint: true})
    const file = await lstat(path, {bigint: true})
    if (await realpath(directory) !== directory || await realpath(path) !== path ||
      !parent.isDirectory() || !file.isFile() || (parent.mode & 0o777n) !== 0o700n ||
      (file.mode & 0o777n) !== 0o600n || file.nlink !== 1n ||
      file.uid !== BigInt(process.getuid?.() ?? -1) || parent.uid !== file.uid || file.size > 8192n) {
      throw new Error("Protected candidate bootstrap required")
    }
    const identity = parentIdentity(parent) + ":" + fileIdentity(file)
    // Bind the bytes to this verified path record, never a later fresh snapshot.
    const held = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    let bytes: Buffer
    try {
      if (fileIdentity(await held.stat({bigint: true})) !== fileIdentity(file)) {
        throw new Error("Candidate bootstrap replaced before read")
      }
      const buffer = Buffer.alloc(8193)
      let size = 0
      while (size <= 8192) {
        profileDeadline(deadline)
        const read = await held.read(buffer, size, buffer.length - size, null)
        profileDeadline(deadline)
        if (!read.bytesRead) break
        size += read.bytesRead
      }
      if (size > 8192 || fileIdentity(await held.stat({bigint: true})) !== fileIdentity(file)) {
        throw new Error("Candidate bootstrap changed during read")
      }
      bytes = buffer.subarray(0, size)
    } finally { await held.close() }
    if (fileIdentity(await lstat(path, {bigint: true})) !== fileIdentity(file) ||
      parentIdentity(await lstat(directory, {bigint: true})) !== parentIdentity(parent)) {
      throw new Error("Candidate bootstrap changed")
    }
    return {bytes, identity}
  }

  private static async executableState(path: string, size: number, deadline: number): Promise<string> {
    profileDeadline(deadline)
    const file = await lstat(path, {bigint: true})
    const parent = await lstat(dirname(path), {bigint: true})
    if (await realpath(path) !== path || !file.isFile() || !parent.isDirectory() ||
      file.uid !== BigInt(process.getuid?.() ?? -1) || parent.uid !== file.uid ||
      (file.mode | parent.mode) & 0o022n || file.nlink !== 1n ||
      file.size !== BigInt(size)) throw new Error("Protected official executable required")
    const loaded = await stat("/proc/self/exe", {bigint: true})
    if (await readlink("/proc/self/exe") !== path || loaded.dev !== file.dev ||
      loaded.ino !== file.ino) throw new Error("Candidate executable/process mismatch")
    profileDeadline(deadline)
    // Parent directory contents change during bootstrap; pin parent location/mode,
    // not its mutable directory mtime/size. File metadata remains exact.
    return fileIdentity(file) + ":" + parentIdentity(parent)
  }

  private static async processState(deadline: number): Promise<string> {
    const proc = "/proc/" + process.pid
    const status = (await boundedProfileRead(proc + "/stat", 4096, deadline)).toString("ascii")
    const fields = status.slice(status.lastIndexOf(")") + 1).trim().split(/\s+/u)
    if (fields.length < 20 || ["Z", "X"].includes(fields[0]) || !/^\d+$/u.test(fields[19]) ||
      (await stat(proc)).uid !== process.getuid?.()) throw new Error("Live candidate process required")
    const command = await boundedProfileRead(proc + "/cmdline", 8192, deadline)
    const environment = await boundedProfileRead(proc + "/environ", 65536, deadline)
    const entries = environment.toString("utf8").split("\0").filter(Boolean)
    const values = Object.fromEntries(entries.map((entry) => {
      const split = entry.indexOf("=")
      if (split < 1) throw new Error("Candidate environment invalid")
      return [entry.slice(0, split), entry.slice(split + 1)]
    }))
    const forbidden = (key: string) => /^(LD_|NODE_|BUN_|OTUI_|OPENTUI_)/u.test(key) ||
      ["OPENCODE_CONFIG_CONTENT", "OPENCODE_CLI_CONFIG_CONTENT"].includes(key)
    const argv = command.toString("utf8").split("\0").filter(Boolean)
    if (Object.keys(values).some(forbidden) || Object.keys(process.env).some(forbidden) ||
      values.OPENCODE_CONFIG_PROJECT_DISABLE !== "1" || process.env.OPENCODE_CONFIG_PROJECT_DISABLE !== "1" ||
      argv.some((arg) => ["--preload", "--require", "--loader", "--eval", "-r", "-e"].includes(arg) ||
        /^(--preload|--require|--loader|--eval)=/u.test(arg))) {
      throw new Error("Unapproved candidate loader selection")
    }
    profileDeadline(deadline)
    return [process.pid, process.getuid?.(), fields[19],
      createHash("sha256").update(command).digest("hex"),
      createHash("sha256").update(environment).digest("hex")].join(":")
  }

  private static async verifierState(deadline: number): Promise<string> {
    profileDeadline(deadline)
    const path = fileURLToPath(import.meta.url)
    const file = await lstat(path, {bigint: true})
    if (await realpath(path) !== path || !file.isFile() || file.size > 131072n ||
      file.nlink !== 1n || file.uid !== BigInt(process.getuid?.() ?? -1) ||
      (file.mode & 0o777n) !== 0o600n) throw new Error("Protected candidate verifier required")
    profileDeadline(deadline)
    return fileIdentity(file)
  }

  static async create(directory: string, version: keyof typeof runtimes): Promise<CandidateClientRuntime> {
    const deadline = profileNow() + 15000
    const pin = runtimes[version]
    const bootstrap = await this.bootstrap(directory, deadline)
    const envelope = object(JSON.parse(bootstrap.bytes.toString("utf8")))
    if (Object.keys(envelope).sort().join() !== "data,sha256") {
      throw new Error("Exact candidate bootstrap required")
    }
    const data = object(envelope.data)
    const keys = Object.keys(data).sort()
    if (keys.join() !== "app_version,executable_path,executable_sha256,family,family_revision,loading,purpose,version" ||
      data.version !== 1 || data.purpose !== "native-runtime-bootstrap" || data.app_version !== version ||
      data.family !== pin.family || data.loading !== "official-embedded" ||
      data.executable_sha256 !== pin.digest || typeof data.family_revision !== "string" ||
      !/^[a-f0-9]{64}$/u.test(data.family_revision) ||
      keys.some((key) => key !== "version" && (typeof data[key] !== "string" ||
        !/^[\x20-\x7e]{1,8192}$/u.test(data[key] as string)))) throw new Error("Exact candidate bootstrap required")
    const canonical = "{" + keys.map((key) => `${JSON.stringify(key)}: ${JSON.stringify(data[key])}`).join(", ") + "}"
    if (envelope.sha256 !== createHash("sha256").update(canonical).digest("hex")) {
      throw new Error("Candidate bootstrap integrity")
    }
    const executable = text(data.executable_path)
    if (!isAbsolute(executable)) throw new Error("Canonical candidate executable required")
    const identity = await this.executableState(executable, pin.size, deadline)
    const processIdentity = await this.processState(deadline)
    const verifierIdentity = await this.verifierState(deadline)
    const held = await open(executable, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      if (fileIdentity(await held.stat({bigint: true})) !== identity.split(":").slice(0, 8).join(":")) {
        throw new Error("Candidate executable changed before cold read")
      }
      const hash = createHash("sha256")
      const chunk = Buffer.alloc(1048576)
      let total = 0
      while (total < pin.size) {
        profileDeadline(deadline)
        const read = await held.read(chunk, 0, Math.min(chunk.length, pin.size - total), total)
        profileDeadline(deadline)
        if (!read.bytesRead) throw new Error("Candidate executable incomplete")
        total += read.bytesRead
        hash.update(chunk.subarray(0, read.bytesRead))
      }
      if (hash.digest("hex") !== pin.digest ||
        await this.executableState(executable, pin.size, deadline) !== identity ||
        fileIdentity(await held.stat({bigint: true})) !== identity.split(":").slice(0, 8).join(":") ||
        await this.processState(deadline) !== processIdentity ||
        await this.verifierState(deadline) !== verifierIdentity) throw new Error("Candidate cold attestation changed")
      const runtime = new CandidateClientRuntime(directory, data.family_revision, pin, executable, held,
        bootstrap.identity, createHash("sha256").update(bootstrap.bytes).digest("hex"), identity, processIdentity,
        verifierIdentity)
      await runtime.check(deadline)
      return runtime
    } catch (error) { await held.close(); throw error }
  }

  async check(deadline = profileNow() + clientTransportDeadlineMs): Promise<void> {
    if (this.invalidated) throw new Error("Candidate runtime invalidated")
    try {
      const bootstrap = await CandidateClientRuntime.bootstrap(this.directory, deadline)
      if (bootstrap.identity !== this.bootstrapIdentity ||
        createHash("sha256").update(bootstrap.bytes).digest("hex") !== this.bootstrapRevision ||
        await CandidateClientRuntime.executableState(this.executable, this.pin.size, deadline) !== this.executableIdentity ||
        fileIdentity(await this.held.stat({bigint: true})) !== this.executableIdentity.split(":").slice(0, 8).join(":") ||
        await CandidateClientRuntime.processState(deadline) !== this.processIdentity ||
        await CandidateClientRuntime.verifierState(deadline) !== this.verifierIdentity) {
        throw new Error("Candidate runtime identity changed")
      }
      profileDeadline(deadline)
    } catch (error) { this.invalidated = true; throw error }
  }

  async close(): Promise<void> { this.invalidated = true; await this.held.close() }
}

/** Wait only for a local timing bound, never for delivery or permission.
 * deadline is the latest possible lease end from a complete bootstrap response.
 * Resolves after that bound; throws Error for excessive/reversed/unreached timing.
 */
async function waitForLeaseRenewal(deadline: number): Promise<void> {
  const maximum = 2 * clientTransportDeadlineMs + 1000
  let remaining = deadline - performance.now()
  if (!Number.isFinite(remaining) || remaining > maximum) {
    throw new Error("Client lease timing unavailable")
  }
  for (let wakeup = 0; remaining > 0 && wakeup < 2; wakeup++) {
    await new Promise<void>((resolve) => setTimeout(resolve, Math.ceil(remaining)))
    const next = deadline - performance.now()
    if (!Number.isFinite(next) || next > remaining || next > maximum) {
      throw new Error("Client lease timing unavailable")
    }
    remaining = next
  }
  if (remaining > 0) throw new Error("Client lease timing unavailable")
}

/** Private, client-purpose Unix transport. No host/control token or project options. */
class ClientChannel {
  private instance = ""
  private sequence = 0
  generation = 0
  private earliestExpiry = 0
  private latestExpiry = 0
  private replyReceivedAt = 0
  active = false
  private identity = ""
  private revision = ""
  private socket = ""
  private socketIdentity = ""
  private token = ""
  private forbiddenInstance = ""

  constructor(
    private readonly directory: string,
    private readonly candidate: CandidateClientRuntime,
  ) {}

  private async descriptor(): Promise<Buffer> {
    await this.candidate.check()
    const path = this.directory + "/client-ingress.json"
    const dir = await lstat(this.directory)
    const file = await lstat(path)
    if (await realpath(this.directory) !== this.directory || await realpath(path) !== path ||
      !dir.isDirectory() || (dir.mode & 0o777) !== 0o700 || !file.isFile() ||
      (file.mode & 0o777) !== 0o600 || file.nlink !== 1 || file.uid !== process.getuid?.() ||
      dir.uid !== file.uid || file.size > 8192) throw new Error("Protected client descriptor required")
    const bytes = await readFile(path)
    const identity = `${dir.dev}:${dir.ino}:${file.dev}:${file.ino}`
    const revision = createHash("sha256").update(bytes).digest("hex")
    if (this.identity && (this.identity !== identity || this.revision !== revision)) {
      throw new Error("Client descriptor changed")
    }
    this.identity = identity
    this.revision = revision
    return bytes
  }

  /** Revalidate the pinned descriptor/socket and issue only a closed bootstrap body. */
  private async bootstrap(command: "register" | "recover"): Promise<void> {
    const envelope = object(JSON.parse((await this.descriptor()).toString("utf8")))
    if (Object.keys(envelope).sort().join() !== "data,sha256") {
      throw new Error("Exact client descriptor required")
    }
    const data = object(envelope.data)
    const keys = Object.keys(data).sort()
    if (keys.join() !== "client_token,endpoint,family,family_revision,purpose,version" ||
      data.version !== 2 || data.purpose !== "native-digest-delivery" || data.family !== this.candidate.pin.family ||
      data.family_revision !== this.candidate.familyRevision) throw new Error("Candidate descriptor family mismatch")
    // Existing Jobs store uses Python json.dumps(sort_keys=True), including spaces.
    const canonical = "{" + keys.map((key) => `${JSON.stringify(key)}: ${JSON.stringify(data[key])}`).join(", ") + "}"
    if (envelope.sha256 !== createHash("sha256").update(canonical).digest("hex")) {
      throw new Error("Client descriptor integrity")
    }
    const endpoint = text(data.endpoint)
    if (!endpoint.startsWith("unix:")) throw new Error("Unix client endpoint required")
    this.socket = endpoint.slice(5)
    if (!isAbsolute(this.socket) || dirname(this.socket) !== this.directory) throw new Error("Private client socket required")
    const socket = await lstat(this.socket)
    if (!socket.isSocket() || (socket.mode & 0o777) !== 0o600 || socket.uid !== process.getuid?.() ||
      socket.nlink !== 1) throw new Error("Protected client socket required")
    const socketIdentity = `${socket.dev}:${socket.ino}`
    if (this.socketIdentity && this.socketIdentity !== socketIdentity) throw new Error("Client socket changed")
    this.socketIdentity = socketIdentity
    this.token = text(data.client_token)
    const sentAt = performance.now()
    const result = await this.send({command})
    if (Object.keys(result).sort().join() !== "generation,instance,lifetime_ms,sequence,status" ||
      result.status !== (command === "recover" ? "recovered" : "registered") ||
      result.sequence !== 0 || result.generation !== 0 || result.lifetime_ms !== 300000 ||
      typeof result.instance !== "string" || !result.instance || result.instance.length > 8192 ||
      result.instance === this.forbiddenInstance) {
      throw new ClientResponseUncertain("Exact fresh client response required")
    }
    this.instance = result.instance
    this.sequence = 0
    this.generation = 0
    // Acceptance is between request dispatch and complete response receipt.
    // The lower bound stops old commands; only the upper permits ordinary renew.
    this.earliestExpiry = sentAt + 300000
    this.latestExpiry = this.replyReceivedAt + 300000
    this.active = true
  }

  async register(): Promise<void> { await this.bootstrap("register") }

  async recover(): Promise<void> { await this.bootstrap("recover") }

  /** A fresh channel retains only descriptor continuity and a token-reuse denial. */
  replacement(candidate = this.candidate): ClientChannel {
    const next = new ClientChannel(this.directory, candidate)
    next.identity = this.identity
    next.revision = this.revision
    next.socketIdentity = this.socketIdentity
    next.forbiddenInstance = this.instance || this.forbiddenInstance
    return next
  }

  async command(command: string, fields: ObjectValue = {}): Promise<ObjectValue> {
    if (!this.active) throw new Error("Client closed")
    this.checkCommandWindow()
    await this.descriptor()
    // Filesystem validation yields. Do not consume a counter/send an old command
    // if its bounded response window crossed the earliest possible expiry meanwhile.
    if (!this.active) throw new Error("Client closed")
    this.checkCommandWindow()
    const result = await this.send({command, instance: this.instance, sequence: ++this.sequence,
      generation: this.generation, ...fields})
    if (result.sequence !== this.sequence || !Number.isSafeInteger(result.generation) ||
      (result.generation as number) < 0) throw new ClientResponseUncertain("Client sequence changed")
    this.generation = result.generation as number
    return result
  }

  private checkCommandWindow(): void {
    if (performance.now() + clientTransportDeadlineMs >= this.earliestExpiry) {
      throw new ClientLeaseBoundary(this.latestExpiry)
    }
  }

  close(): void {
    this.forbiddenInstance = this.instance || this.forbiddenInstance
    this.active = false; this.token = ""; this.instance = ""
    this.sequence = 0; this.generation = 0
    this.earliestExpiry = 0; this.latestExpiry = 0; this.replyReceivedAt = 0
  }

  private send(value: ObjectValue): Promise<ObjectValue> {
    const bytes = Buffer.from(JSON.stringify(value))
    if (bytes.length > 16384) return Promise.reject(new Error("Client command bound"))
    let pending: ReturnType<typeof request> | undefined
    let deadline: ReturnType<typeof setTimeout> | undefined
    return new Promise<ObjectValue>((resolve, reject) => {
      const req = pending = request({socketPath: this.socket, path: "/client", method: "POST",
        headers: {Authorization: `Bearer ${this.token}`, "Content-Type": "application/json",
          "Content-Length": bytes.length}}, (response) => {
        response.on("error", (error: Error) => reject(new ClientResponseUncertain(error.message)))
        response.on("aborted", () => reject(new ClientResponseUncertain("Client response aborted")))
        const chunks: Buffer[] = []
        let size = 0
        response.on("data", (chunk: Buffer) => {
          size += chunk.length
          if (size > 131072) req.destroy(new Error("Client response bound"))
          else chunks.push(Buffer.from(chunk))
        })
        response.on("end", () => {
          try {
            const result = object(JSON.parse(Buffer.concat(chunks).toString("utf8")))
            if (response.statusCode === 403 && Object.keys(result).join() === "status" && result.status === "denied") {
              throw new ClientCommandDenied(`Client command denied: ${String(value.command)}`)
            }
            if (response.statusCode !== 200 || result.status === "denied") {
              throw new ClientResponseUncertain("Unexpected client response")
            }
            this.replyReceivedAt = performance.now()
            resolve(result)
          } catch (error) {
            reject(error instanceof ClientCommandDenied ? error :
              new ClientResponseUncertain(error instanceof Error ? error.message : "Invalid client response"))
          }
        })
      })
      // Bound total transport time, not only idle gaps between incoming bytes.
      deadline = setTimeout(() => req.destroy(new Error("Client command deadline")), clientTransportDeadlineMs)
      req.setTimeout(clientTransportDeadlineMs, () => req.destroy(new Error("Client command deadline")))
      req.on("error", (error: Error) => reject(new ClientResponseUncertain(error.message)))
      req.end(bytes)
    }).finally(() => {
      if (deadline !== undefined) clearTimeout(deadline)
      pending?.destroy()
    })
  }
}

interface PreparedDisplay {
  readonly root: string
  readonly session: string
  readonly generation: number
  readonly transaction: string
  readonly summary: string
  readonly expires: number
}

export interface ClientDisconnectResult {
  /** effective requires the ordered service disconnect ACK; uncertain is not an ACK. */
  readonly status: "effective" | "uncertain"
}

/** Synchronous SDK teardown with separate protected disconnect completion.
 * state() is diagnostic only. settled() initiates cleanup if needed and returns the
 * same completion promise on every call, without rejecting. It reports effective
 * only after the service ACK, never merely because local teardown or a queue ended.
 * A lost original disconnect remains uncertain even after fresh recovery/retirement.
 */
export type ClientCleanup = (() => void) & {
  readonly state: () => ObjectValue
  readonly settled: () => Promise<ClientDisconnectResult>
}

interface ControllerOwnership {
  active: boolean
  /** Failed local cleanup keeps this renderer reserved, even without a live channel. */
  cleanupUncertain?: boolean
  /** Closed channel continuity only; no cached counters authorize recovery. */
  uncertain: ClientChannel | undefined
}

const controllers = new WeakMap<CliRenderer, ControllerOwnership>()

type UnavailableReason = "runtime-verification" | "client-connection" | "request-unavailable"

const unavailableMessages: Readonly<Record<UnavailableReason, string>> = {
  "runtime-verification": "Runtime verification failed; check approved setup.",
  "client-connection": "Client unavailable; check service setup.",
  "request-unavailable": "Request unavailable; check service and work routing.",
}

/** Pure informational rows. reason is a closed local stage, never exception text.
 * Returns JSX with unknown capture/pause state; rendering confers no authority.
 */
function UnavailableLabel(props: {readonly reason: UnavailableReason}): JSX.Element {
  return <box flexDirection="column" flexShrink={0}>
    <text content="Memory: unavailable | Capture: unknown | Pause: unknown"
      height={1} flexShrink={0} wrapMode="none" truncate={false} fg="#ffffff" bg="#000000" />
    <text content={unavailableMessages[props.reason]}
      height={1} flexShrink={0} wrapMode="none" truncate={false} fg="#ffffff" bg="#000000" />
  </box>
}

/** Activate the protected production Full TUI client; errors fail closed.
 * ctx is the actual SDK context. Returns cleanup, never a service/admin capability.
 * Source-adjacent descriptor is operator-controlled, not ctx.options or worker JSON.
 * Setup/attestation errors propagate. The default plugin separately displays safe stages.
 */
export async function activateCaptureClient(ctx: Plugin.Context): Promise<ClientCleanup> {
  return activateClient(ctx, () => {})
}

/** Activate with a local stage reporter, not a diagnostic supplied by the service.
 * ctx is the SDK context; report receives only a closed failure-stage selection.
 * Returns cleanup; runtime, registration and SDK setup errors propagate unchanged.
 */
async function activateClient(
  ctx: Plugin.Context, report: (reason: UnavailableReason) => void,
): Promise<ClientCleanup> {
  report("runtime-verification")
  if (!supportsRuntime(ctx.app.version) || ctx.renderer.screenMode !== "alternate-screen" ||
    !ctx.renderer.nativeScene?.driver?.usesOutput(process.stdout) ||
    !process.stdin.isTTY || !process.stdout.isTTY ||
    process.argv.some((arg) => ["mini", "run", "acp", "web"].includes(arg))) {
    throw new Error("Supported native Full TUI required")
  }
  const previous = controllers.get(ctx.renderer)
  if (previous?.active) throw new Error("One native capture client controller required")
  const ownership: ControllerOwnership = {active: true, uncertain: previous?.uncertain}
  controllers.set(ctx.renderer, ownership)
  let candidate: CandidateClientRuntime | undefined
  try {
    const directory = dirname(await realpath(fileURLToPath(import.meta.url)))
    candidate = await CandidateClientRuntime.create(directory, ctx.app.version)
    report("client-connection")
    return await activateOwnedClient(ctx, ownership, candidate)
  }
  catch (error) {
    try { if (candidate) await candidate.close() }
    finally {
      ownership.active = ownership.cleanupUncertain === true
      if (!candidate && !(error instanceof ClientResponseUncertain)) ownership.uncertain = undefined
    }
    throw error
  }
}

/** ctx is the actual SDK context; ownership reserves this renderer until teardown.
 * Returns synchronous cleanup with one settled promise. Bootstrap/SDK errors propagate.
 * Two automatic recovery attempts share one budget for this controller's lifetime.
 */
async function activateOwnedClient(
  ctx: Plugin.Context, ownership: ControllerOwnership, candidate: CandidateClientRuntime,
): Promise<ClientCleanup> {
  let channel = ownership.uncertain?.replacement(candidate) ??
    new ClientChannel(dirname(await realpath(fileURLToPath(import.meta.url))), candidate)
  const resources: (() => void)[] = []
  /** Release all acquired local resources once; return false on any release error.
   * Takes no arguments. SDK errors are contained so later releases still run.
   */
  function releaseResources(): boolean {
    let released = true
    for (const release of resources.splice(0).reverse()) {
      // Try every local cleanup even if an SDK release fails. Such a failure
      // makes teardown uncertain; it must not become an effective disconnect.
      try { release() } catch { released = false }
    }
    return released
  }
  let recoveryAttempts = 0
  async function recoverChannel(): Promise<void> {
    while (recoveryAttempts < 2) {
      const next = channel.replacement()
      channel.close(); channel = next; recoveryAttempts++
      try {
        await next.recover()
        ownership.uncertain = undefined
        return
      } catch (error) {
        next.close()
        ownership.uncertain = error instanceof ClientResponseUncertain ? next : undefined
        if (!(error instanceof ClientResponseUncertain) || recoveryAttempts >= 2) throw error
      }
    }
    ownership.uncertain = channel
    throw new ClientResponseUncertain("Client recovery budget exhausted")
  }
  try {
  if (ownership.uncertain) await recoverChannel()
  else {
    try { await channel.register() }
    catch (error) {
      channel.close()
      if (!(error instanceof ClientResponseUncertain)) throw error
      ownership.uncertain = channel
      await recoverChannel()
    }
  }
  const [prepared, setPrepared] = createSignal<PreparedDisplay>()
  const [readState, setReadState] = createSignal<{
    readonly root: string; readonly capture: boolean; readonly paused: boolean
    readonly vaultSearch: boolean
    readonly pendingCaptures: boolean
    readonly project?: string | null
    readonly coverage?: string
    readonly result?: string
  }>()
  const [unavailable, setUnavailable] = createSignal<{
    readonly root: string; readonly reason: UnavailableReason
  }>()
  let rows: readonly TextRenderable[] = []
  let focused = false
  let disposed = false
  let epoch = 0
  let connectionEpoch = 0
  let bound = ""
  let status = "registered"
  let cellDenial = ""
  let capture: boolean | undefined
  let queue = Promise.resolve()
  let refreshPending = false
  let refreshAgain = false
  let disconnect: Promise<ClientDisconnectResult> | undefined
  let dialogPending = false
  let openMemoryDialog: object | undefined
  const selected = () => {
    const route = ctx.ui.router.current()
    if (route.type !== "session" || !ctx.data.session.get(route.sessionID) ||
      ctx.data.session.root(route.sessionID) !== route.sessionID ||
      (ctx.ui.tabs.enabled() && !ctx.ui.tabs.list().some((tab) => tab.active && tab.sessionID === route.sessionID))) return ""
    return route.sessionID
  }
  const observer = new FrameDeliveryObserver(ctx.renderer, () => {
    const current = prepared()
    if (!current || performance.now() >= current.expires) return undefined
    return {root: current.root, session: current.session, generation: current.generation,
      summary: current.summary, rows, connectionEpoch, connected: channel.active,
      selected: focused && selected() === current.root}
  }, (observation) => {
    const current = prepared()
    if (disposed || observation.connectionEpoch !== connectionEpoch ||
      !current || current.generation !== observation.generation || current.root !== observation.root ||
      current.summary !== observation.summary || performance.now() >= current.expires) return
    // Retain the historical event/transaction before any later UI change. The server
    // still validates current read/routing/day/backlog/instance and lease authority.
    enqueue(async (owner, lifetime) => {
      status = "delivered-command"
      const result = await owner.command("delivered", {transaction: current.transaction,
        delivered_at: observation.presentationObservedAt,
        observation: {frameId: observation.frameId, root: observation.root,
          session: observation.session, generation: observation.generation, summary: observation.summary}})
      if (!live(owner, lifetime)) return
      clearPrepared()
      if (result.status !== "recorded" && result.status !== "unchanged") {
        throw new ClientResponseUncertain("Delivery not recorded")
      }
      status = String(result.status)
    })
  })
  resources.push(() => observer.dispose())
  const recoveryCommands = [
    {id: "work-memory.pending-captures", title: "Pending capture jobs", palette: true,
      group: "Work memory", bind: false, run: showPendingCaptures,
      enabled: () => readState()?.root === selected() && readState()?.pendingCaptures === true},
    {id: "work-memory.retry-capture", title: "Retry pending capture job", palette: true,
      group: "Work memory", bind: false, run: showPendingCaptures,
      enabled: () => readState()?.root === selected() && readState()?.pendingCaptures === true && readState()?.paused === false},
  ] as const
  const release = registerDigestPanel(ctx, prepared, (value) => { rows = value }, (sessionID) => {
    ctx.keymap.layer(() => ({mode: "global", commands: sessionID === selected() ? recoveryCommands : []}))
  })
  resources.push(release)
  // Fullscreen review replaces the composer. Only the active surface owns recovery commands.
  const releaseState = ctx.ui.slot({append: "session.composer.top", render: (input) => {
    // The 2.2.7 keymap provider belongs to the mounted TUI, not the async setup root.
    ctx.keymap.layer(() => ({mode: "global", commands: input.sessionID === selected() ? [
      {id: "work-memory.suggest-topic", title: "Suggest topic note", palette: true,
        group: "Work memory", bind: false, run: suggestTopic,
        enabled: () => readState()?.project === undefined},
      {id: "work-memory.search-vault", title: "Search work vault", palette: true,
        group: "Work memory", bind: false, run: searchVault,
        enabled: () => readState()?.root === selected() && readState()?.vaultSearch === true},
      ...(ctx.ui.panel.current()?.name === "work-memory-digest" ? [] : recoveryCommands),
    ] : []}))
    const label = () => {
      const current = readState()
      if (input.sessionID !== selected() || !current || current.root !== input.sessionID) {
        return "Memory: unknown | Capture: unknown | Pause: unknown"
      }
      if (current.project === null) return "Work memory: off | No assigned profile"
      const profile = current.project ? ` | Profile: ${current.project}` : ""
      return `Memory: available | Capture: ${current.capture ? "on" : "off"} | Pause: ${current.paused ? "yes" : "no"}${profile}${current.coverage ?? ""}`
    }
    const failure = () => input.sessionID === selected() && unavailable()?.root === input.sessionID
      ? unavailable()?.reason : undefined
    const result = () => {
      const current = readState()
      return current?.root === input.sessionID && current.root === selected() && current.project !== null
        ? current.result : undefined
    }
    return <Show when={failure()} keyed fallback={<box flexDirection="column" flexShrink={0}>
      <text content={label()} height={1} flexShrink={0} wrapMode="none"
        truncate={false} fg="#ffffff" bg="#000000" />
      <Show when={result()} keyed>
        {(detail) => <text content={detail} wrapMode="word" flexShrink={0} fg="#ffffff" bg="#000000" />}
      </Show>
    </box>}>
      {(reason) => <UnavailableLabel reason={reason} />}
    </Show>
  }})
  resources.push(releaseState)

  function live(owner: ClientChannel, lifetime: number): boolean {
    return !disposed && owner === channel && lifetime === connectionEpoch && owner.active
  }

  function clearPrepared(): void {
    setPrepared(undefined)
    // A completed/retired digest must not leave an empty fullscreen panel hiding
    // the normal task or the separately rendered read-only memory state.
    if (ctx.ui.panel.current()?.name === "work-memory-digest") ctx.ui.panel.close()
  }

  function clearMemoryDialog(): void {
    if (!openMemoryDialog) return
    openMemoryDialog = undefined
    ctx.ui.dialog.clear()
  }

  function showReadOnlyMemoryDialog(title: string, detail: string): void {
    const view = {}
    openMemoryDialog = view
    ctx.ui.dialog.show(() => <WorkMemoryDialog title={title} detail={topicLiteral(detail)}
      height={Math.max(3, Math.min(24, ctx.renderer.height - 12))}
      dismiss={() => { if (openMemoryDialog === view) clearMemoryDialog() }} />,
    () => { if (openMemoryDialog === view) openMemoryDialog = undefined })
    ctx.ui.dialog.set({size: "xlarge", centered: true})
    ctx.renderer.requestRender()
  }

  async function showPendingCaptures(): Promise<void> {
    const root = selected()
    const snapshot = epoch
    const owner = channel
    const lifetime = connectionEpoch
    const current = () => live(owner, lifetime) && focused && root === selected() && snapshot === epoch && bound === root
    if (!root || !current() || dialogPending || openMemoryDialog ||
      readState()?.root !== root || readState()?.pendingCaptures !== true) return
    dialogPending = true
    clearPrepared()
    const input = {}
    try {
      let listing: ReturnType<typeof pendingCaptureJobs> | undefined
      await enqueue(async () => {
        if (!current()) return
        status = "pending-captures"
        const result = await owner.command("pending-captures")
        if (current()) listing = pendingCaptureJobs(result)
      })
      if (!listing || !current()) return
      const {paused, jobs} = listing
      if (!jobs.length) {
        showReadOnlyMemoryDialog("Pending capture jobs", "No accepted jobs are pending in this checkout.")
        return
      }
      if (paused) {
        showReadOnlyMemoryDialog("Pending capture jobs", captureRetryDenial("paused") + "\n\n" +
          jobs.map((job) => job.detail).join("\n\n"))
        return
      }

      openMemoryDialog = input
      const jobId = await ctx.ui.dialog.select({
        title: "Pending capture jobs",
        placeholder: "Select a job to review",
        options: jobs.map((job) => ({
          value: job.id,
          title: `Job ${job.id.slice(0, 12)} - ${job.remaining[0]}`,
          description: `${job.saved.length} saved, ${job.remaining.length} remaining`,
        })),
      })
      if (openMemoryDialog !== input) return
      openMemoryDialog = undefined
      const selectedJob = jobs.find((job) => job.id === jobId)
      if (!selectedJob || !current()) return
      await enqueue(async () => {
        if (!current()) return
        status = "preview-capture-retry"
        const preview = await owner.command("preview-capture-retry", {job_id: selectedJob.id})
        if (!current()) return
        if (preview.status === "retry-unavailable") {
          showReadOnlyMemoryDialog("Capture job", `${captureRetryDenial(preview.reason)}\n\nLast listed progress:\n\n${selectedJob.detail}`)
          return
        }
        const job = captureProgress(preview)
        const confirmation = text(preview.confirmation)
        if (preview.status !== "retry-preview" || job.id !== selectedJob.id || !job.remaining.length) {
          throw new ClientResponseUncertain("Invalid capture retry preview")
        }
        const view = {}
        openMemoryDialog = view
        const sendDecision = (approve: boolean) => {
          if (!current()) return
          dialogPending = true
          const command = approve ? "approve-capture-retry" : "dismiss-capture-retry"
          void enqueue(async () => {
            if (!current()) return
            status = command
            try {
              const result = await owner.command(command, {confirmation})
              if (!approve || !current()) return
              if (result.status === "retry-unavailable") {
                ctx.ui.toast.show({message: captureRetryDenial(result.reason)})
                return
              }
              const progress = captureProgress(result)
              if (progress.id !== selectedJob.id || result.status !== (progress.remaining.length ? "pending" : "applied")) {
                throw new ClientResponseUncertain("Invalid capture retry result")
              }
              showReadOnlyMemoryDialog("Capture retry result", `${result.status === "applied" ? "Applied" : "Pending"}\n\n${progress.detail}`)
            } catch (error) {
              if (approve && current()) ctx.ui.toast.show({message: "Retry result unavailable. Check Pending capture jobs before retrying."})
              throw error
            }
          }).finally(() => { dialogPending = false })
        }
        const choose = (approve: boolean) => {
          if (openMemoryDialog !== view) return
          clearMemoryDialog()
          sendDecision(approve)
        }
        ctx.ui.dialog.show(() => <WorkMemoryDialog title="Retry this capture job?"
          detail={topicLiteral(job.detail + "\n\nConfirm to retry only the remaining files.")}
          height={Math.max(3, Math.min(24, ctx.renderer.height - 12))}
          approve={() => choose(true)} approveLabel="[A] Retry" dismiss={() => choose(false)} />,
        () => {
          if (openMemoryDialog !== view) return
          openMemoryDialog = undefined
          sendDecision(false)
        })
        ctx.ui.dialog.set({size: "xlarge", centered: true})
        ctx.renderer.requestRender()
      })
    } catch {
      if (current()) ctx.ui.toast.show({message: "Pending capture jobs unavailable."})
    } finally {
      if (openMemoryDialog === input) clearMemoryDialog()
      dialogPending = false
    }
  }

  function suggestTopic(): void {
    const root = selected()
    const snapshot = epoch
    const current = () => focused && root === selected() && snapshot === epoch
    if (!root || !current() || disposed || dialogPending || openMemoryDialog) return
    dialogPending = true
    clearPrepared()
    void enqueue(async (owner, lifetime) => {
      if (!current()) return
      if (bound !== root) {
        status = "bind"
        const result = await owner.command("bind", {session_id: root})
        if (!live(owner, lifetime) || !current()) return
        if (result.root !== root || result.session !== root) throw new Error("Native selected root changed")
        bound = root
      }
      status = "topic-preview"
      const result = await owner.command("topic-preview")
      if (!live(owner, lifetime) || !current()) return
      let detail = topicMessage(result.status)
      let approval: string | undefined
      if (result.status === "preview") {
        approval = text(result.approval)
        if (typeof result.diff !== "string" || Buffer.byteLength(result.diff) > 32768) {
          throw new ClientResponseUncertain("Invalid topic diff")
        }
        detail = `${text(result.target)}\n\nSaved reply (${text(result.source_at)}; provisional):\n` +
          `${text(result.excerpt)}\n\n${result.diff}`
      } else if (Array.isArray(result.candidates)) {
        detail += "\n\n" + result.candidates.map(text).join("\n")
      } else if (typeof result.target === "string") {
        detail += "\n\n" + text(result.target)
      }
      const view = {}
      openMemoryDialog = view
      const choose = (apply: boolean) => {
        if (openMemoryDialog !== view) return
        clearMemoryDialog()
        sendDecision(apply)
      }
      const sendDecision = (apply: boolean) => {
        if (!approval || !current() || !live(owner, lifetime)) return
        const command = apply ? "topic-approve" : "topic-dismiss"
        void enqueue(async (active, generation) => {
          if (active !== owner || generation !== lifetime || !current() || bound !== root) return
          status = command
          try {
            const decision = await active.command(command, {approval})
            if (!apply || !live(active, generation) || !current()) return
            ctx.ui.toast.show({message: decision.status === "applied" ? "Topic note saved." : topicMessage(decision.status)})
          } catch (error) {
            if (apply && current()) ctx.ui.toast.show({message: "Approval result unavailable. Open Suggest topic note again to check."})
            throw error
          }
        })
      }
      ctx.ui.dialog.show(() => <WorkMemoryDialog title="Review topic suggestion" detail={topicLiteral(detail)}
        height={Math.max(3, Math.min(24, ctx.renderer.height - 12))}
        approve={approval ? () => choose(true) : undefined} dismiss={() => choose(false)} />,
      () => {
        if (openMemoryDialog !== view) return
        openMemoryDialog = undefined
        sendDecision(false)
      })
      ctx.ui.dialog.set({size: "xlarge", centered: true})
      ctx.renderer.requestRender()
    }).finally(() => { dialogPending = false })
  }

  async function searchVault(): Promise<void> {
    const root = selected()
    const snapshot = epoch
    const current = () => !disposed && focused && root === selected() && snapshot === epoch
    if (!root || !current() || dialogPending || openMemoryDialog ||
      readState()?.root !== root || readState()?.vaultSearch !== true) return
    dialogPending = true
    clearPrepared()
    const input = {}
    openMemoryDialog = input
    try {
      const query = (await ctx.ui.dialog.prompt({title: "Search work vault", placeholder: "Topic or term"}))?.trim()
      if (openMemoryDialog !== input) return
      openMemoryDialog = undefined
      if (!query || !current()) return
      await enqueue(async (owner, lifetime) => {
        if (!current() || bound !== root) return
        status = "vault-search"
        const response = await owner.command("vault-search", {query})
        if (!live(owner, lifetime) || !current()) return
        let detail = "Work vault search unavailable."
        if (response.status === "invalid-search-query") detail = "Enter up to 12 search terms (256 bytes)."
        else if (response.status === "vault-search-disabled") detail = "Work vault search is not enabled for this profile."
        else if (response.status === "searched") {
          if (!Array.isArray(response.hits) || response.hits.length > 5) {
            throw new ClientResponseUncertain("Invalid search results")
          }
          detail = response.hits.map((value) => {
            const hit = object(value)
            const start = integer(hit.start_line)
            const end = integer(hit.end_line)
            if (start < 1 || end < start || typeof hit.truncated !== "boolean") {
              throw new ClientResponseUncertain("Invalid search citation")
            }
            return `${text(hit.path)}:${start}-${end}\n${text(hit.excerpt)}${hit.truncated ? " [excerpt shortened]" : ""}`
          }).join("\n\n") || "No matching notes."
        }
        showReadOnlyMemoryDialog("Work vault search results", detail)
      })
    } catch {
      if (openMemoryDialog === input) clearMemoryDialog()
      if (current()) ctx.ui.toast.show({message: "Work vault search unavailable."})
    } finally {
      dialogPending = false
    }
  }

  function enqueue(operation: (owner: ClientChannel, lifetime: number) => Promise<void>): Promise<void> {
    const owner = channel
    const lifetime = connectionEpoch
    const selection = selected()
    const selectionEpoch = epoch
    queue = queue.then(async () => { if (live(owner, lifetime)) await operation(owner, lifetime) }).catch(async (error: unknown) => {
      if (owner !== channel || lifetime !== connectionEpoch) return
      const recoverable = error instanceof ClientResponseUncertain &&
        (status === "delivered-command" || status.startsWith("topic-") || status === "vault-search" ||
          status === "pending-captures" || status.endsWith("-capture-retry"))
      const boundary = error instanceof ClientLeaseBoundary ? error : undefined
      const failure = `uncertain: ${status}: ${error instanceof ClientCommandDenied
        ? `Client command denied: ${status}` : "Client unavailable"}`
      const sameSelection = selection && selection === selected() && selectionEpoch === epoch
      // Sequence/response uncertainty is not replayed with cached instance state.
      connectionEpoch++; epoch++; channel.close(); observer.invalidate(); clearPrepared(); clearMemoryDialog()
      bound = ""; capture = undefined
      setReadState(undefined)
      setUnavailable(sameSelection ? {root: selection, reason: "request-unavailable"} : undefined)
      ownership.uncertain = recoverable ? channel : undefined
      status = failure
      if ((!recoverable && !boundary) || (disposed && !boundary)) return
      try {
        if (boundary) {
          // No old command was sent. Fence it immediately, but do not register
          // early while acceptance/reply latency could leave the old slot active.
          await waitForLeaseRenewal(boundary.renewAfter)
          if (disposed) return
          const next = channel.replacement()
          channel = next
          try { await next.register() }
          catch (registrationError) {
            next.close()
            if (!(registrationError instanceof ClientResponseUncertain)) throw registrationError
            ownership.uncertain = next
            await recoverChannel()
          }
        } else await recoverChannel()
        if (disposed) return
        status = "recovered"
        setUnavailable(undefined)
        // Current SDK selection/focus, not the retired preparation or write event.
        refresh()
      } catch (recoveryError) {
        channel.close()
        ownership.uncertain = recoveryError instanceof ClientResponseUncertain ? channel : undefined
        status = `${failure}; recovery: unavailable`
      }
    })
    return queue
  }

  function refresh(): void {
    const session = selected()
    const snapshot = epoch
    if (!focused || !session || disposed || dialogPending || openMemoryDialog ||
      (prepared() && performance.now() < prepared()!.expires)) return
    if (refreshPending) { refreshAgain = true; return }
    refreshPending = true
    void enqueue(async (owner, lifetime) => {
      if (snapshot !== epoch || !focused || session !== selected()) return
      if (bound !== session) {
        status = "bind"
        const result = await owner.command("bind", {session_id: session})
        if (!live(owner, lifetime)) return
        if (result.root !== session || result.session !== session) throw new Error("Native selected root changed")
        bound = session
      }
      status = "read-state"
      const state = await owner.command("read-state")
      if (!live(owner, lifetime)) return
      if (typeof state.capture !== "boolean" || typeof state.paused !== "boolean" ||
        state.routing !== "protected-read") throw new Error("Current read/capture state required")
      capture = state.capture
      if (snapshot !== epoch || !focused || session !== selected()) return
      let coverage: string | undefined
      if (state.coverage !== undefined) {
        const partial = object(state.coverage)
        const omitted = integer(partial.omitted)
        const pending = integer(partial.pending)
        if (typeof partial.read_limited !== "boolean") throw new Error("Invalid capture coverage")
        coverage = partial.read_limited ? " | Partial: read limit" : ` | Partial: ${omitted} omitted, ${pending} pending`
      }
      const project = state.project === undefined || state.project === null ? state.project : text(state.project)
      if (typeof project === "string" && !/^[a-z0-9][a-z0-9_.-]{0,63}$/u.test(project)) {
        throw new ClientResponseUncertain("Invalid work memory profile")
      }
      const captureResult = state.capture_result === undefined
        ? (state.capture ? undefined : "Capture result: Off")
        : captureResultLabel(state.capture_result)
      setReadState({root: session, capture: state.capture, paused: state.paused, coverage,
        vaultSearch: state.vault_search === true, pendingCaptures: state.review === true,
        project, result: captureResult})
      setUnavailable(undefined)
      status = state.capture === false ? "read:capture-off" : "read:capture-on"
      if (project !== undefined && state.review !== true) return
      const result = await owner.command("prepare")
      if (!live(owner, lifetime)) return
      status = `prepare:${result.status}`
      if (snapshot !== epoch || !focused || session !== selected() || result.status !== "ready") return
      const display: PreparedDisplay = {root: text(result.root), session: text(result.session),
        generation: integer(result.generation), transaction: text(result.transaction),
        summary: text(result.summary), expires: performance.now() + integer(result.expires_ms)}
      if (display.root !== session || display.session !== session) throw new Error("Prepared native root changed")
      setPrepared(display)
      ctx.ui.panel.open("work-memory-digest", {presentation: "fullscreen"})
      ctx.renderer.requestRender()
    }).finally(() => {
      refreshPending = false
      if (refreshAgain) { refreshAgain = false; refresh() }
    })
  }

  function invalidate(): void {
    epoch++; observer.invalidate(); clearPrepared(); clearMemoryDialog()
    setReadState(undefined); setUnavailable(undefined)
    enqueue(async (owner, lifetime) => {
      await owner.command("invalidate")
      if (live(owner, lifetime)) bound = ""
    })
  }
  const focus = () => { focused = true; refresh() }
  const blur = () => { focused = false; invalidate() }
  const resize = () => { invalidate(); refresh() }
  const interaction = () => {
    // A real native key event is an eligible interaction, not proof of delivery.
    // Do not replace a valid prepared transaction while its exact write is pending.
    if (!prepared() || performance.now() >= prepared()!.expires) refresh()
  }
  resources.push(() => ctx.renderer.off(CliRenderEvents.FOCUS, focus))
  ctx.renderer.on(CliRenderEvents.FOCUS, focus)
  resources.push(() => ctx.renderer.off(CliRenderEvents.BLUR, blur))
  ctx.renderer.on(CliRenderEvents.BLUR, blur)
  resources.push(() => ctx.renderer.off(CliRenderEvents.RESIZE, resize))
  ctx.renderer.on(CliRenderEvents.RESIZE, resize)
  resources.push(() => ctx.renderer.keyInput.off("keypress", interaction))
  ctx.renderer.keyInput.on("keypress", interaction)
  let previous = selected()
  createRoot((dispose) => {
    resources.push(dispose)
    createEffect(() => {
      const current = selected()
      if (current !== previous) { previous = current; invalidate(); refresh() }
    })
    return dispose
  })
  const timer = setInterval(() => {
    if (!prepared() || performance.now() >= prepared()!.expires) refresh()
  }, 30000)
  resources.push(() => clearInterval(timer))
  const cleanup = () => {
    if (disposed) return
    disposed = true; epoch++; focused = false
    let localCleanup = true
    try { clearPrepared(); clearMemoryDialog() } catch { localCleanup = false }
    localCleanup = releaseResources() && localCleanup
    // Retire a known instance through its own purpose channel, never an admin API.
    // A lost disconnect stays uncertain even if recovery retires it and a fresh
    // ordered disconnect completes. No old command/counter is replayed.
    disconnect = queue.then(async (): Promise<ClientDisconnectResult> => {
      let uncertain = !channel.active || !localCleanup
      if (!channel.active) {
        if (!ownership.uncertain) return {status: "uncertain"}
        await recoverChannel()
      }
      async function retire(): Promise<void> {
        const generation = channel.generation
        const result = await channel.command("disconnect")
        if (result.status !== "effective" || result.generation !== generation + 1) {
          throw new ClientResponseUncertain("Exact disconnect response required")
        }
        ownership.uncertain = undefined
      }
      try { await retire() }
      catch (error) {
        channel.close()
        ownership.uncertain = error instanceof ClientResponseUncertain ? channel : undefined
        if (error instanceof ClientLeaseBoundary) {
          // Hold exclusive local teardown through the possible-active interval.
          // Expiry is not an effective disconnect ACK, even after this wait.
          await waitForLeaseRenewal(error.renewAfter)
          return {status: "uncertain"}
        }
        if (!(error instanceof ClientResponseUncertain)) throw error
        uncertain = true
        await recoverChannel()
        try { await retire() }
        catch (freshError) {
          ownership.uncertain = freshError instanceof ClientResponseUncertain ? channel : undefined
          throw freshError
        }
      }
      return {status: uncertain ? "uncertain" : "effective"}
    }).catch((): ClientDisconnectResult => ({status: "uncertain"}))
      .finally(() => { channel.close() })
    disconnect = disconnect.then(async (result): Promise<ClientDisconnectResult> => {
      try { await candidate.close(); return result }
      catch { return {status: "uncertain"} }
      finally { ownership.active = !localCleanup }
    })
  }
  return Object.assign(cleanup, {settled: () => { cleanup(); return disconnect! },
    state: () => ({status, capture, focused, rows: rows.length,
    unavailableReason: unavailable()?.root === selected() ? unavailable()?.reason : undefined,
    denial: observer.denialStage, cellDenial,
    cellMatch: prepared() ? verifyLiteralCells(ctx.renderer, rows, prepared()!.summary, (value) => {cellDenial = value}) : false,
    panel: ctx.ui.panel.current()?.name ?? "", frame: ctx.renderer.frameId,
    geometry: rows.map((row) => [row.screenX, row.screenY, row.width, row.height])})})
  } catch (error) {
    if (!releaseResources() || error instanceof ClientCleanupUncertain) {
      ownership.cleanupUncertain = true
    }
    // A known registration may have succeeded before SDK mounting failed.
    // Retire only through its authenticated ordered channel, without recovering
    // or treating teardown as proof of successful setup or memory delivery.
    if (channel.active) {
      try {
        const generation = channel.generation
        const result = await channel.command("disconnect")
        if (result.status !== "effective" || result.generation !== generation + 1) {
          throw new ClientResponseUncertain("Exact disconnect response required")
        }
        ownership.uncertain = undefined
      } catch (disconnectError) {
        ownership.uncertain = disconnectError instanceof ClientResponseUncertain ? channel : undefined
      }
    }
    channel.close()
    throw error
  }
}

/** Default SDK setup with a fixed-text fallback after failed activation cleanup.
 * ctx is the native context. Returns informational cleanup, not a read/capture grant.
 * Unsupported non-Full-TUI use, duplicate owners or slot-registration failure throw
 * a constant error. No exception detail or vault-derived reason is rendered.
 */
async function setupCaptureClient(ctx: Plugin.Context): Promise<ClientCleanup> {
  let reason: UnavailableReason = "runtime-verification"
  try { return await activateClient(ctx, (stage) => { reason = stage }) }
  catch {
    if (controllers.get(ctx.renderer)?.active || ctx.renderer.screenMode !== "alternate-screen" ||
      !process.stdin.isTTY || !process.stdout.isTTY) throw new Error("Memory client unavailable")
    const ownership = controllers.get(ctx.renderer) ?? {active: false, uncertain: undefined}
    ownership.active = true
    controllers.set(ctx.renderer, ownership)
    let release: () => void
    try {
      release = ctx.ui.slot({append: "session.composer.top",
        render: () => <UnavailableLabel reason={reason} />})
    } catch {
      ownership.active = false
      throw new Error("Memory client unavailable; check supported Full TUI setup")
    }
    let disposed = false
    const result = Promise.resolve<ClientDisconnectResult>({status: "uncertain"})
    const cleanup = () => {
      if (disposed) return
      disposed = true
      // This informational fallback never reports an effective disconnect, even
      // if SDK cleanup fails. settled() must still return its uncertain promise.
      try { release(); ownership.active = false }
      catch { ownership.cleanupUncertain = true }
    }
    return Object.assign(cleanup, {settled: () => { cleanup(); return result },
      state: () => ({status: "unavailable", startup: true, unavailableReason: reason})})
  }
}

export default Plugin.define({id: "work-memory-digest", setup: setupCaptureClient})
