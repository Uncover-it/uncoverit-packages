const API_URL = "https://api.uncoverit.org/private";
const WEBSOCKET_URL = "wss://api.uncoverit.org/websocket";
const BALANCE_URL = "https://www.uncoverit.org/api/balance";

const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;
const MAX_FILE_SIZE = 100 * 1024 * 1024;

const DEFAULT_WAIT_MS = 20 * 60 * 1000;
// the server pushes every status change except queue positions; asking also keeps
// proxies from closing a socket that is quiet for the whole sandbox run
const STATUS_POLL_MS = 10 * 1000;
// a parked job is not in memory, so there is nothing to watch until it is recovered
const PARKED_RETRY_MS = 60 * 1000;
const BACKOFF_MS = [1000, 2000, 5000, 10000, 30000];

export interface BalanceResponseType {
  requests_left: number;
  created_at: Date;
  expiration_date: Date;
}

interface RawBalanceResponse {
  requests_left: number;
  created_at: string;
  expiration_date: string;
}

const JOB_STATUSES = [
  "RESERVED",
  "QUEUED_STATIC",
  "HASHING",
  "RUNNING_STATIC",
  "DONE_STATIC_ONLY",
  "QUEUED_DYNAMIC",
  "RUNNING_DYNAMIC",
  "DONE_BOTH",
  "DYNAMIC_ANALYSIS_DOWN",
  "INVALID_FILE_UPLOADED",
  "UPLOAD_EXPIRED",
  "SERVER_SHUTTING_DOWN",
  "FAILED",
  "CANCELLED",
] as const;

/** Where an analysis is in the pipeline, as the WebSocket reports it. */
export type JobStatus = (typeof JOB_STATUSES)[number];

const PENDING_STATUSES = [
  "RESERVED",
  "QUEUED_STATIC",
  "HASHING",
  "RUNNING_STATIC",
  "QUEUED_DYNAMIC",
  "RUNNING_DYNAMIC",
  "DYNAMIC_ANALYSIS_DOWN",
] as const;

/** The statuses a report can have while the analysis is still running. */
export type PendingStatus = (typeof PENDING_STATUSES)[number];

// the report can be fetched
const FINISHED: JobStatus[] = ["DONE_STATIC_ONLY", "DONE_BOTH", "CANCELLED"];
// static analysis has saved its report, while the sandbox run may still be going
const STATIC_DONE: JobStatus[] = ["QUEUED_DYNAMIC", "RUNNING_DYNAMIC", "DYNAMIC_ANALYSIS_DOWN", ...FINISHED];
// there will never be a report
const DEAD_END: JobStatus[] = ["FAILED", "INVALID_FILE_UPLOADED", "UPLOAD_EXPIRED"];

export interface UploadResponseType {
  sha256: string;
  /**
   * - `QUEUED`: uploaded and queued for analysis.
   * - `ALREADY_ANALYZED`: a report already exists, fetch it.
   * - `ALREADY_QUEUED`: someone else uploaded the same file and it is being analyzed, wait for it.
   */
  status: "QUEUED" | "ALREADY_ANALYZED" | "ALREADY_QUEUED";
}

export interface Tag {
  name: string;
  heat: number;
}

export interface StaticAnalysisDataType {
  fileName: string;
  date: string;
  staticAnalysisDuration: string;
  tags: Tag[];
  sizeInBytes: number;
  configs?: Record<string, unknown>;
  blake3Hash: string;
  sha512Hash: string;
  sha256Hash: string;
  sha1Hash: string;
  mD5Hash: string;
  ssDeep: string;
}

export interface NetworkConnection {
  ip?: string;
  port?: number;
  hostName?: string;
  country?: string;
}

export interface HttpRequest {
  url: string;
  hostname?: string;
  httpMethod: string;
  /** The fields of a multipart form body. */
  postBody?: Record<string, string>;
  /** Any other request body. */
  postBodyString?: string;
  responseStatusCode?: number;
  responseContentType?: string;
  responseSize?: number;
  /** A text answer, cut to 64 KiB. */
  responseBodyString?: string;
  /** Any other answer is a file: its SHA-256. */
  responseSha256?: string;
}

export interface FlaggedFile {
  filePath: string;
  tags: Tag[];
}

export interface IndicatorEntry {
  /** The fingerprint of the process, see {@link ProcessInfo.fingerPrint}. */
  process?: string;
  path?: string;
  flaggedItem?: string;
}

export interface Indicator {
  description: string;
  heat: number;
  entries: IndicatorEntry[];
}

export interface ProcessInfo {
  pid: number;
  path?: string;
  parentPid?: number;
  parentPath?: string;
  cmdLineArgs?: string;
  decodedCmdLineArgs?: string;
  heat: number;
  timestamp: number;
  /** Fingerprints of the child processes. */
  children: string[];
  /** Pid and spawn time; the key of `outboundConnectionsTCP` / `outboundConnectionsUDP`. */
  fingerPrint: string;
  parentFingerPrint: string;
  /** Scored as the sample's own process; the rest is Windows' background activity. Missing in older reports. */
  isSample?: boolean;
}

export interface VirtualMachineMessage {
  message: string;
  type: string;
}

export interface DynamicAnalysisMetadata {
  runtimeConfig?: {
    antiTrigonometry: boolean;
    timeoutInSeconds: number;
    waitBeforeStartingPayloadInSeconds: number;
    fileType: number;
    stubArguments: string[];
  };
  startedAt: string;
  endedAt: string;
  dynamicAnalysisDuration: string;
  timeTakenToParseRawData: string;
  timeTakenToYaraScan: string;
  eventsParsedPerSecond: number;
  filesScannedPerSecond: number;
  /** Event counters of the run, e.g. `totalEventCount`, `fileCreateEvents`, `spawnedProcesses`. */
  eventCounts: Record<string, number>;
}

/** One sandbox run of a sample. */
export interface DynamicAnalysisDataType {
  sha256Hash: string;
  machineId: string;
  overallHeat: number;
  metadata: DynamicAnalysisMetadata;
  tags: Tag[];
  messages: VirtualMachineMessage[];
  configs: Record<string, unknown>;
  httpRequests: HttpRequest[];
  /** Keyed by process fingerprint. */
  outboundConnectionsTCP: Record<string, NetworkConnection[]>;
  /** Keyed by process fingerprint. */
  outboundConnectionsUDP: Record<string, NetworkConnection[]>;
  dnsQueries: NetworkConnection[];
  flaggedFiles: FlaggedFile[];
  /** Keyed by category. */
  indicators: Record<string, Indicator[]>;
  processes: ProcessInfo[];
}

/** The analysis is over: the static report and every sandbox run. */
export interface FinishedReportType {
  sha256: string;
  status: "DONE";
  static: StaticAnalysisDataType;
  /** Empty when a config was found statically (no sandbox run) or the sandbox run was cancelled. */
  dynamic: DynamicAnalysisDataType[];
}

/** The analysis is still running. */
export interface PendingReportType {
  sha256: string;
  status: PendingStatus;
}

export type ReportType = FinishedReportType | PendingReportType;

/** Static analysis is over: its report. The sandbox run may still be going. */
export interface FinishedStaticReportType {
  sha256: string;
  status: "DONE";
  static: StaticAnalysisDataType;
}

export type StaticReportType = FinishedStaticReportType | PendingReportType;

/** The analysis is over: every sandbox run. */
export interface FinishedDynamicReportType {
  sha256: string;
  status: "DONE";
  /** Empty when a config was found statically (no sandbox run) or the sandbox run was cancelled. */
  dynamic: DynamicAnalysisDataType[];
}

export type DynamicReportType = FinishedDynamicReportType | PendingReportType;

export interface ReportOptions {
  /**
   * Cache finished reports in-process, keyed by API key + hash, so a repeat call for
   * the same report is returned without a new (billed) request.
   *
   * Off by default to avoid storing data twice when you maintain your own
   * cache. Set to `true` to enable. Defaults to `false`.
   */
  cache?: boolean;
}

export interface WaitForReportOptions extends ReportOptions {
  /** Give up after this many milliseconds. Defaults to 20 minutes. */
  timeoutMs?: number;
  /**
   * Called with every status the analysis reports, e.g. `("QUEUED_DYNAMIC", ["2", "5"])`
   * for position 2 of 5 in the sandbox queue.
   */
  onStatus?: (status: JobStatus, args: string[]) => void;
}

/** The analysis ended without a report: `FAILED`, `INVALID_FILE_UPLOADED` or `UPLOAD_EXPIRED`. */
export class UncoveritAnalysisError extends Error {
  readonly status: JobStatus;

  constructor(status: JobStatus) {
    super(`Uncover it: Analysis ended with ${status}`);
    this.name = "UncoveritAnalysisError";
    this.status = status;
  }
}

function requireApiKey(apiKey: string): void {
  if (!apiKey) {
    throw new Error("Uncover it: API Key is required");
  }
}

function normalizeSha256(hash: string): string {
  if (typeof hash !== "string" || !SHA256_REGEX.test(hash)) {
    throw new Error("Uncover it: File hash must be a valid SHA-256 string");
  }
  // the server stores everything under the lower-case hash
  return hash.toLowerCase();
}

async function sha256Of(file: Blob): Promise<string> {
  const buffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

// the server only accepts Windows PE (EXE and DLL), Linux ELF and MSI files
async function isSupportedFile(file: Blob): Promise<boolean> {
  if (file.size < 64) {
    return false;
  }
  const head = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  const startsWith = (magic: number[]) => magic.every((b, i) => head[i] === b);

  return (
    startsWith([0x4d, 0x5a]) || // MZ
    startsWith([0x7f, 0x45, 0x4c, 0x46]) || // \x7FELF
    startsWith([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) // OLE (MSI)
  );
}

async function readJson(response: Response): Promise<any> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// the parts of a 200 answer are checked before they are returned or cached
function isStaticReport(value: unknown): value is StaticAnalysisDataType {
  return isObject(value) && typeof value.sha256Hash === "string" && Array.isArray(value.tags);
}

function isRunList(value: unknown): value is DynamicAnalysisDataType[] {
  return Array.isArray(value) && value.every(isObject);
}

function unexpectedAnswer(response: Response, what: string): Error {
  return new Error(`Uncover it: Unexpected ${what} answer. ${response.status}: ${response.statusText}`);
}

async function apiError(response: Response, message: string): Promise<Error> {
  let errorMessage = `Uncover it: ${message} ${response.status}: ${response.statusText}`;
  const body = await readJson(response);
  if (body?.error) {
    errorMessage += `. ${body.error}`;
  }
  return new Error(errorMessage);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

/**
 * Fetches the remaining balance, creation date and expiration date
 *
 * @param apiKey - API Key
 */
export async function fetchBalance(
  apiKey: string,
): Promise<BalanceResponseType> {
  requireApiKey(apiKey);

  const response = await fetch(BALANCE_URL, {
    method: "GET",
    headers: { Authorization: apiKey },
  });

  if (!response.ok) {
    let errorMessage = `Uncover it API Error: ${response.status} ${response.statusText}`;

    try {
      const errorBody = (await response.json()) as any;
      if (errorBody?.error) {
        errorMessage = errorBody.error;
      }
    } catch (e) {}

    throw new Error(errorMessage);
  }

  const data = (await response.json()) as RawBalanceResponse;

  return {
    requests_left: data.requests_left,
    created_at: new Date(data.created_at),
    expiration_date: new Date(data.expiration_date),
  };
}

/**
 * Check if a file was already uploaded to Uncover it (analyzed or still being analyzed).
 * Free, and works with a key that has no requests left.
 *
 * **IMPORTANT**: {@link upload} does not need this: it tells you itself when a file was already uploaded.
 *
 * @returns boolean
 *
 * @param apiKey - API Key
 * @param file - The `File` or `Blob` object to check, or its SHA-256 hash string.
 *
 * @example
 * // Check using a File object
 * const exists = await exists("YOUR_API_KEY", myFileObject);
 *
 * @example
 * // Check using a SHA-256 hash
 * const exists = await exists("YOUR_API_KEY", "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e");
 */
export async function exists(
  apiKey: string,
  file: Blob | File | string,
): Promise<boolean> {
  requireApiKey(apiKey);

  let hash: string;

  if (typeof file === "string") {
    hash = normalizeSha256(file);
  } else if (typeof (file as any)?.arrayBuffer === "function") {
    hash = await sha256Of(file);
  } else {
    throw new Error(
      "Uncover it: Invalid input: file must be a File/Blob object or a SHA-256 hash string",
    );
  }

  const response = await fetch(`${API_URL}/sample/${hash}/exists`, {
    headers: {
      authorization: apiKey,
    },
  });

  if (!response.ok) {
    throw await apiError(response, "Failed to check the file.");
  }

  const body = await readJson(response);
  if (typeof body?.exists !== "boolean") {
    throw unexpectedAnswer(response, "exists");
  }

  return body.exists;
}

/**
 * Upload a file to Uncover it. Follow the analysis with {@link waitForReport}.
 *
 * @returns the file's SHA-256 and whether it was queued, already analyzed or already queued
 *
 * @param apiKey - API Key
 * @param file - The `File` object (or a `Blob` with a `name`).
 *
 * @example
 * // Uploading a file and waiting for its report
 * const { sha256 } = await upload("YOUR_API_KEY", myFileObject);
 * const report = await waitForReport("YOUR_API_KEY", sha256);
 */
export async function upload(
  apiKey: string,
  file: Blob | File,
): Promise<UploadResponseType> {
  requireApiKey(apiKey);

  if (file.size > MAX_FILE_SIZE) {
    throw new Error("Uncover it: File size exceeds the 100MB limit");
  }

  const fileName = (file as any).name;

  if (!fileName) {
    throw new Error(
      "Uncover it: File name is missing. Please ensure you are passing a File object.",
    );
  }

  if (!(await isSupportedFile(file))) {
    throw new Error(
      "Uncover it: Unsupported file type. Only Windows executables and DLLs, Linux ELF and MSI files are accepted.",
    );
  }

  const formData = new FormData();
  formData.append("file", file, fileName);

  const response = await fetch(`${API_URL}/upload`, {
    method: "POST",
    headers: {
      authorization: apiKey,
    },
    body: formData,
  });

  const body = await readJson(response);
  const sha256: string | undefined = body?.sha256;

  if (sha256) {
    if (response.status === 200) {
      return { sha256, status: "QUEUED" };
    }
    if (response.status === 202) {
      return { sha256, status: "ALREADY_ANALYZED" };
    }
    if (response.status === 400) {
      return { sha256, status: "ALREADY_QUEUED" };
    }
  }

  let errorMessage = `Uncover it: Failed to upload file. ${response.status}: ${response.statusText}`;
  if (body?.error) {
    errorMessage += `. ${body.error}`;
  }
  throw new Error(errorMessage);
}

type FinishedType = FinishedReportType | FinishedStaticReportType | FinishedDynamicReportType;

interface Endpoint<T extends FinishedType> {
  /** Appended to `/sample/{sha256}`. */
  path: "" | "/static" | "/dynamic";
  name: string;
  /** The result of a 200 answer, or null when the answer isn't one. */
  finished: (sha256: string, body: any) => T | null;
}

const BOTH: Endpoint<FinishedReportType> = {
  path: "",
  name: "report",
  finished: (sha256, body) =>
    isStaticReport(body?.static) && isRunList(body?.dynamic)
      ? { sha256, status: "DONE", static: body.static, dynamic: body.dynamic }
      : null,
};

const STATIC: Endpoint<FinishedStaticReportType> = {
  path: "/static",
  name: "static report",
  finished: (sha256, body) =>
    isStaticReport(body?.static) ? { sha256, status: "DONE", static: body.static } : null,
};

const DYNAMIC: Endpoint<FinishedDynamicReportType> = {
  path: "/dynamic",
  name: "dynamic report",
  finished: (sha256, body) =>
    isRunList(body?.dynamic) ? { sha256, status: "DONE", dynamic: body.dynamic } : null,
};

// finished reports, keyed by API key, hash and endpoint
const reportCache = new Map<string, FinishedType>();

/**
 * Clears the in-process report cache of {@link report}, {@link staticReport}, {@link dynamicReport}
 * and the `waitFor*` functions.
 *
 * Useful in long-running processes to free memory, since the cache otherwise
 * grows for every unique API key + hash queried.
 */
export function clearReportCache(): void {
  reportCache.clear();
}

function cached<T extends FinishedType>(apiKey: string, sha256: string, endpoint: Endpoint<T>): T | undefined {
  return reportCache.get(`${apiKey}:${sha256}${endpoint.path}`) as T | undefined;
}

async function fetchReport<T extends FinishedType>(
  apiKey: string,
  hash: string,
  endpoint: Endpoint<T>,
  options: ReportOptions,
  // aborts both the request and the read of its body
  signal?: AbortSignal,
): Promise<T | PendingReportType | null> {
  requireApiKey(apiKey);
  const sha256 = normalizeSha256(hash);

  if (options.cache) {
    const hit = cached(apiKey, sha256, endpoint);
    if (hit) {
      return hit;
    }
  }

  const response = await fetch(`${API_URL}/sample/${sha256}${endpoint.path}`, {
    headers: {
      authorization: apiKey,
    },
    signal,
  });

  if (response.status === 404) {
    return null;
  }

  if (response.status === 202) {
    const body = await readJson(response);
    signal?.throwIfAborted();
    if (!PENDING_STATUSES.includes(body?.status)) {
      throw unexpectedAnswer(response, endpoint.name);
    }
    return { sha256: body.sha256 ?? sha256, status: body.status };
  }

  if (!response.ok) {
    throw await apiError(response, `Failed to fetch ${endpoint.name}.`);
  }

  const body = await readJson(response);
  signal?.throwIfAborted();
  const result = endpoint.finished(body?.sha256 ?? sha256, body);
  if (!result) {
    throw unexpectedAnswer(response, endpoint.name);
  }

  // only a finished report is final, a pending one changes
  if (options.cache) {
    reportCache.set(`${apiKey}:${sha256}${endpoint.path}`, result);
  }

  return result;
}

/**
 * Gets the report of a file from its SHA-256 hash: the static report and every sandbox run.
 *
 * While the analysis is still running, only its status is returned
 * (`status` is not `"DONE"`): ask again later, or use {@link waitForReport}.
 * To get the static report before the sandbox run ends, use {@link staticReport}.
 *
 * @returns the report, or `null` when the file is unknown (or its analysis failed)
 *
 * @param apiKey - API Key
 * @param hash - SHA-256 hash.
 * @param options - Optional settings. Set `{ cache: true }` to cache finished
 * reports in-process and serve repeat calls without a new (billed) request.
 *
 * @example
 * // Fetching a report
 * const data = await report("YOUR_API_KEY", hash);
 * if (data?.status === "DONE") console.log(data.static.tags, data.dynamic);
 *
 * @example
 * // Cache the result so a repeat call isn't billed again
 * const data = await report("YOUR_API_KEY", hash, { cache: true });
 */
export async function report(
  apiKey: string,
  hash: string,
  options: ReportOptions = {},
): Promise<ReportType | null> {
  return fetchReport(apiKey, hash, BOTH, options);
}

/**
 * Gets the static report of a file from its SHA-256 hash.
 *
 * It is ready as soon as static analysis is done, usually within seconds of the upload,
 * while the sandbox run may still be going. Until then only the status is returned
 * (`status` is not `"DONE"`): ask again later, or use {@link waitForStaticReport}.
 *
 * @returns the static report, or `null` when the file is unknown (or its analysis failed)
 *
 * @param apiKey - API Key
 * @param hash - SHA-256 hash.
 * @param options - Optional settings. Set `{ cache: true }` to cache finished
 * reports in-process and serve repeat calls without a new (billed) request.
 *
 * @example
 * const data = await staticReport("YOUR_API_KEY", hash);
 * if (data?.status === "DONE") console.log(data.static.tags, data.static.configs);
 */
export async function staticReport(
  apiKey: string,
  hash: string,
  options: ReportOptions = {},
): Promise<StaticReportType | null> {
  return fetchReport(apiKey, hash, STATIC, options);
}

/**
 * Gets every sandbox run of a file from its SHA-256 hash.
 *
 * Like {@link report}, it only returns the runs once the whole analysis is over. Until then only
 * the status is returned (`status` is not `"DONE"`): ask again later, or use {@link waitForDynamicReport}.
 *
 * @returns the sandbox runs (an empty list when there was none), or `null` when the file is
 * unknown (or its analysis failed)
 *
 * @param apiKey - API Key
 * @param hash - SHA-256 hash.
 * @param options - Optional settings. Set `{ cache: true }` to cache finished
 * reports in-process and serve repeat calls without a new (billed) request.
 *
 * @example
 * const data = await dynamicReport("YOUR_API_KEY", hash);
 * if (data?.status === "DONE") console.log(data.dynamic.map((run) => run.overallHeat));
 */
export async function dynamicReport(
  apiKey: string,
  hash: string,
  options: ReportOptions = {},
): Promise<DynamicReportType | null> {
  return fetchReport(apiKey, hash, DYNAMIC, options);
}

type WatchOutcome =
  // the analysis ended with this status
  | { kind: "final"; status: JobStatus }
  // parked until a sandbox node comes back, and not in memory
  | { kind: "parked" }
  // the socket never opened: the hash is unknown, or finished more than 30 seconds ago
  | { kind: "not_live" }
  // an open socket closed without a status
  | { kind: "dropped" }
  // onStatus threw
  | { kind: "callback_error"; error: unknown }
  | { kind: "timeout" };

function parseStatus(message: string): { status: JobStatus; args: string[] } | null {
  const separator = message.indexOf(":");
  const status = (separator === -1 ? message : message.slice(0, separator)) as JobStatus;
  if (!JOB_STATUSES.includes(status)) {
    return null;
  }

  // QUEUED_*:<position>:<total>; RESERVED:<time> has colons of its own
  const rest = separator === -1 ? "" : message.slice(separator + 1);
  const args = status.startsWith("QUEUED_") ? rest.split(":") : rest ? [rest] : [];
  return { status, args };
}

// Follows the analysis on the WebSocket until it reaches one of `stopAt` or a dead end, the socket closes or the time is up
function watch(
  sha256: string,
  timeoutMs: number,
  stopAt: JobStatus[],
  onStatus?: (status: JobStatus, args: string[]) => void,
): Promise<WatchOutcome> {
  return new Promise((resolve) => {
    const ws = new WebSocket(`${WEBSOCKET_URL}?h=${sha256}`);
    let opened = false;
    let settled = false;
    let poll: ReturnType<typeof setInterval> | undefined;

    const finish = (outcome: WatchOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearInterval(poll);
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      if (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN) {
        ws.close();
      }
      resolve(outcome);
    };

    const timer = setTimeout(() => finish({ kind: "timeout" }), timeoutMs);

    // A final status arrives as the close reason, and also as a text frame first when the
    // analysis had already ended on connect. finish() makes sure it is acted on once.
    const handle = (message: string): JobStatus | null => {
      const parsed = parseStatus(message);
      if (!parsed || settled) return null;

      try {
        onStatus?.(parsed.status, parsed.args);
      } catch (error) {
        // thrown from a socket listener it would be uncaught: reject the wait with it instead
        finish({ kind: "callback_error", error });
        return null;
      }
      if (stopAt.includes(parsed.status) || DEAD_END.includes(parsed.status)) {
        finish({ kind: "final", status: parsed.status });
      }
      return parsed.status;
    };

    ws.onopen = () => {
      opened = true;
      poll = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) ws.send("STATUS");
      }, STATUS_POLL_MS);
    };

    ws.onmessage = (event) => {
      if (typeof event.data === "string") handle(event.data);
    };

    // onclose always follows and decides
    ws.onerror = () => {};

    ws.onclose = (event) => {
      const status = event.reason ? handle(event.reason) : null;
      if (status === "DYNAMIC_ANALYSIS_DOWN") {
        finish({ kind: "parked" });
      } else {
        finish({ kind: opened ? "dropped" : "not_live" });
      }
    };
  });
}

// Waits on the WebSocket until the analysis reaches one of `stopAt`, then fetches the endpoint once
async function waitFor<T extends FinishedType>(
  apiKey: string,
  hash: string,
  endpoint: Endpoint<T>,
  stopAt: JobStatus[],
  options: WaitForReportOptions,
): Promise<T | null> {
  requireApiKey(apiKey);
  const sha256 = normalizeSha256(hash);

  if (options.cache) {
    const hit = cached(apiKey, sha256, endpoint);
    if (hit) {
      return hit;
    }
  }

  const deadline = Date.now() + (options.timeoutMs ?? DEFAULT_WAIT_MS);
  const remaining = () => deadline - Date.now();
  let retries = 0;
  const backoff = () => BACKOFF_MS[Math.min(retries++, BACKOFF_MS.length - 1)];

  while (remaining() > 0) {
    const outcome = await watch(sha256, remaining(), stopAt, options.onStatus);

    if (outcome.kind === "timeout") {
      break;
    }
    if (outcome.kind === "callback_error") {
      throw outcome.error;
    }
    if (outcome.kind === "final" && DEAD_END.includes(outcome.status)) {
      throw new UncoveritAnalysisError(outcome.status);
    }
    if (outcome.kind === "parked") {
      // no fetch here: a parked job only answers its status
      await sleep(Math.min(PARKED_RETRY_MS, remaining()));
      continue;
    }
    if (outcome.kind === "dropped") {
      await sleep(Math.min(backoff(), remaining()));
      continue;
    }

    // done, or not live: the answer says which. The fetch has to end by the same deadline
    let result: T | PendingReportType | null;
    try {
      result = await fetchReport(
        apiKey,
        sha256,
        endpoint,
        { cache: options.cache },
        AbortSignal.timeout(Math.max(0, remaining())),
      );
    } catch (error) {
      if ((error as Error)?.name === "TimeoutError") {
        break;
      }
      throw error;
    }
    if (result === null || result.status === "DONE") {
      return result as T | null;
    }

    // still running, although the socket was refused
    await sleep(Math.min(backoff(), remaining()));
  }

  throw new Error(`Uncover it: Timed out waiting for the ${endpoint.name}`);
}

/**
 * Waits for the analysis of a file to end, then gets its report.
 *
 * Follows the analysis on the WebSocket and fetches the report once, when it is done.
 * A sandbox run takes up to about 10 minutes, plus its time in the queue.
 *
 * @returns the report, or `null` when the file is unknown
 *
 * @throws {UncoveritAnalysisError} when the analysis ends without a report
 * (`FAILED`, `INVALID_FILE_UPLOADED` or `UPLOAD_EXPIRED`)
 *
 * @param apiKey - API Key
 * @param hash - SHA-256 hash, e.g. from {@link upload}.
 * @param options - `timeoutMs` (default 20 minutes), `onStatus` for progress and `cache`.
 *
 * @example
 * const { sha256 } = await upload("YOUR_API_KEY", myFileObject);
 * const data = await waitForReport("YOUR_API_KEY", sha256, {
 *   onStatus: (status, args) => console.log(status, args),
 * });
 */
export async function waitForReport(
  apiKey: string,
  hash: string,
  options: WaitForReportOptions = {},
): Promise<FinishedReportType | null> {
  return waitFor(apiKey, hash, BOTH, FINISHED, options);
}

/**
 * Waits for static analysis to end, then gets the static report.
 *
 * Returns as soon as the static report is ready, usually within seconds, without waiting
 * for the sandbox run. Get the sandbox runs later with {@link waitForDynamicReport}.
 *
 * @returns the static report, or `null` when the file is unknown
 *
 * @throws {UncoveritAnalysisError} when the analysis ends without a report
 * (`FAILED`, `INVALID_FILE_UPLOADED` or `UPLOAD_EXPIRED`)
 *
 * @param apiKey - API Key
 * @param hash - SHA-256 hash, e.g. from {@link upload}.
 * @param options - `timeoutMs` (default 20 minutes), `onStatus` for progress and `cache`.
 *
 * @example
 * const { sha256 } = await upload("YOUR_API_KEY", myFileObject);
 * const first = await waitForStaticReport("YOUR_API_KEY", sha256);
 * console.log(first?.static.configs);
 * const runs = await waitForDynamicReport("YOUR_API_KEY", sha256);
 */
export async function waitForStaticReport(
  apiKey: string,
  hash: string,
  options: WaitForReportOptions = {},
): Promise<FinishedStaticReportType | null> {
  return waitFor(apiKey, hash, STATIC, STATIC_DONE, options);
}

/**
 * Waits for the analysis of a file to end, then gets its sandbox runs.
 *
 * Like {@link waitForReport}, but without the static report: use it after {@link waitForStaticReport}.
 *
 * @returns the sandbox runs (an empty list when there was none), or `null` when the file is unknown
 *
 * @throws {UncoveritAnalysisError} when the analysis ends without a report
 * (`FAILED`, `INVALID_FILE_UPLOADED` or `UPLOAD_EXPIRED`)
 *
 * @param apiKey - API Key
 * @param hash - SHA-256 hash, e.g. from {@link upload}.
 * @param options - `timeoutMs` (default 20 minutes), `onStatus` for progress and `cache`.
 */
export async function waitForDynamicReport(
  apiKey: string,
  hash: string,
  options: WaitForReportOptions = {},
): Promise<FinishedDynamicReportType | null> {
  return waitFor(apiKey, hash, DYNAMIC, FINISHED, options);
}
