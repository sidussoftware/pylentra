import { Channel, invoke } from "@tauri-apps/api/core";
import type { ApiError } from "./bindings/ApiError";
import type { ExportDone } from "./bindings/ExportDone";
import type { Connection } from "./bindings/Connection";
import type { ForwardRule } from "./bindings/ForwardRule";
import type { Group } from "./bindings/Group";
import type { ImportCounts } from "./bindings/ImportCounts";
import type { ImportPick } from "./bindings/ImportPick";
import type { KnownHostEntry } from "./bindings/KnownHostEntry";
import type { Library } from "./bindings/Library";
import type { Listing } from "./bindings/Listing";
import type { PromptAnswer } from "./bindings/PromptAnswer";
import type { SessionEvent } from "./bindings/SessionEvent";
import type { ScanResult } from "./bindings/ScanResult";
import type { Settings } from "./bindings/Settings";
import type { Snippet } from "./bindings/Snippet";
import type { Warning } from "./bindings/Warning";

// Raw channel bodies arrive as an ArrayBuffer (InvokeResponseBody::Raw); a
// number[] is accepted too, in case the body went through JSON.
const toBytes = (m: ArrayBuffer | ArrayLike<number>): Uint8Array =>
  m instanceof ArrayBuffer ? new Uint8Array(m) : Uint8Array.from(m);

// `onData` calls `done` once the bytes are rendered: the session stops reading
// the server while too many are not.
export type OnData = (bytes: Uint8Array, done: () => void) => void;

function openWithChannels(
  command: string,
  args: Record<string, unknown>,
  onData: OnData,
  onEvent: (e: SessionEvent) => void,
): Promise<string> {
  const data = new Channel<ArrayBuffer | number[]>();
  const events = new Channel<SessionEvent>();
  events.onmessage = onEvent;
  const id = invoke<string>(command, { ...args, data, events });
  // Cumulative, so a lost acknowledgement is made good by the next one.
  let rendered = 0;
  data.onmessage = (m) => {
    const bytes = toBytes(m);
    onData(bytes, () => {
      const total = (rendered += bytes.length);
      id.then((id) => invoke<void>("session_ack", { id, total })).catch(
        () => {},
      );
    });
  };
  return id;
}

// One wrapper per Rust command; a failed command rejects with an ApiError.
// Tauri converts camelCase argument names to the snake_case ones in Rust.
export const api = {
  libraryGet: () => invoke<Library>("library_get"),
  startupWarnings: () => invoke<ApiError[]>("startup_warnings"),
  connectionSave: (
    connection: Connection,
    password: string | null = null,
    passphrase: string | null = null,
  ) =>
    invoke<Warning[]>("connection_save", { connection, password, passphrase }),
  connectionDependents: (id: string) =>
    invoke<string[]>("connection_dependents", { id }),
  connectionDelete: (id: string) => invoke<void>("connection_delete", { id }),
  groupSave: (group: Group) => invoke<void>("group_save", { group }),
  groupDelete: (id: string) => invoke<void>("group_delete", { id }),
  sshConfigScan: () => invoke<ScanResult>("ssh_config_scan"),
  connectionsImport: (connections: Connection[], groupId: string | null) =>
    invoke<number>("connections_import", { connections, groupId }),
  // The file dialogs open on the Rust side; `null` means the user cancelled.
  libraryExport: (exportedAt: string) =>
    invoke<ExportDone | null>("library_export", { exportedAt }),
  // `lang`: the language the UI is shown in, for the dialog's filter label.
  libraryImportPreview: (lang: string) =>
    invoke<ImportPick | null>("library_import_preview", { lang }),
  libraryImport: (selected: string[]) =>
    invoke<ImportCounts>("library_import", { selected }),
  settingsGet: () => invoke<Settings>("settings_get"),
  settingsSave: (settings: Settings) =>
    invoke<void>("settings_save", { settings }),
  snippetsGet: () => invoke<Snippet[]>("snippets_get"),
  snippetSave: (snippet: Snippet) => invoke<void>("snippet_save", { snippet }),
  snippetDelete: (id: string) => invoke<void>("snippet_delete", { id }),
  sessionOpen: (
    connectionId: string,
    cols: number,
    rows: number,
    onData: OnData,
    onEvent: (e: SessionEvent) => void,
  ) =>
    openWithChannels(
      "session_open",
      { connectionId, cols, rows },
      onData,
      onEvent,
    ),

  // Opens a session for a connection that is not saved in the library.
  sessionOpenQuick: (
    connection: Connection,
    cols: number,
    rows: number,
    onData: OnData,
    onEvent: (e: SessionEvent) => void,
  ) =>
    openWithChannels(
      "session_open_quick",
      { connection, cols, rows },
      onData,
      onEvent,
    ),

  sessionWrite: (id: string, data: string | Uint8Array): Promise<void> => {
    const bytes =
      typeof data === "string" ? new TextEncoder().encode(data) : data;
    // Raw body, not a JSON array of numbers: a big paste stays small.
    return invoke<void>("session_write", bytes, { headers: { id } });
  },

  sessionResize: (id: string, cols: number, rows: number) =>
    invoke<void>("session_resize", { id, cols, rows }),
  sessionAnswer: (id: string, answer: PromptAnswer) =>
    invoke<void>("session_answer", { id, answer }),
  sessionClose: (id: string) => invoke<void>("session_close", { id }),
  forwardStart: (sessionId: string, rule: ForwardRule) =>
    invoke<number>("forward_start", { sessionId, rule }),
  forwardStop: (sessionId: string, forwardId: number) =>
    invoke<void>("forward_stop", { sessionId, forwardId }),
  // An empty dir lists the remote home. Transfers answer with their id; the
  // pick and download dialogs open on the Rust side (`null`: cancelled).
  sftpList: (sessionId: string, dir: string) =>
    invoke<Listing>("sftp_list", { sessionId, dir }),
  // `lang`: the language the UI is shown in, for the dialog's title.
  sftpDownload: (sessionId: string, items: string[], lang: string) =>
    invoke<number | null>("sftp_download", { sessionId, items, lang }),
  sftpUploadPick: (
    sessionId: string,
    remoteDir: string,
    folder: boolean,
    lang: string,
  ) =>
    invoke<number | null>("sftp_upload_pick", {
      sessionId,
      remoteDir,
      folder,
      lang,
    }),
  sftpUploadDrop: (sessionId: string, dropId: number, remoteDir: string) =>
    invoke<number>("sftp_upload_drop", { sessionId, dropId, remoteDir }),
  sftpCancel: (sessionId: string, transferId: number) =>
    invoke<void>("sftp_cancel", { sessionId, transferId }),
  knownHostForget: (host: string, port: number) =>
    invoke<number>("known_host_forget", { host, port }),
  knownHostsClear: () => invoke<void>("known_hosts_clear"),
  knownHostsList: () => invoke<KnownHostEntry[]>("known_hosts_list"),
  logDir: () => invoke<string>("log_dir"),
};
