// Minimal strict VS Code Extension API declarations for zero-dependency reproducible compilation.
declare module "vscode" {
  export interface Disposable {
    dispose(): unknown;
  }

  export enum DiagnosticSeverity {
    Error = 0,
    Warning = 1,
    Information = 2,
    Hint = 3,
  }

  export enum StatusBarAlignment {
    Left = 1,
    Right = 2,
  }

  export enum ViewColumn {
    Active = -1,
    Beside = -2,
    One = 1,
    Two = 2,
    Three = 3,
  }

  export enum ConfigurationTarget {
    Global = 1,
    Workspace = 2,
    WorkspaceFolder = 3,
  }

  export class Position {
    readonly line: number;
    readonly character: number;
    constructor(line: number, character: number);
  }

  export class Range {
    readonly start: Position;
    readonly end: Position;
    constructor(start: Position, end: Position);
    constructor(startLine: number, startCharacter: number, endLine: number, endCharacter: number);
    contains(positionOrRange: Position | Range): boolean;
  }

  export class Uri {
    readonly fsPath: string;
    readonly scheme: string;
    readonly path: string;
    static file(path: string): Uri;
    static parse(value: string): Uri;
    toString(): string;
  }

  export class Diagnostic {
    range: Range;
    message: string;
    severity: DiagnosticSeverity;
    source?: string;
    code?: string | number | { value: string | number; target: Uri };
    constructor(range: Range, message: string, severity?: DiagnosticSeverity);
  }

  export interface DiagnosticCollection extends Disposable {
    readonly name: string;
    set(uri: Uri, diagnostics: readonly Diagnostic[] | undefined): void;
    delete(uri: Uri): void;
    clear(): void;
  }

  export class WorkspaceEdit {
    replace(uri: Uri, range: Range, newText: string): void;
    insert(uri: Uri, position: Position, newText: string): void;
  }

  export class CodeActionKind {
    static readonly QuickFix: CodeActionKind;
    readonly value: string;
  }

  export interface Command {
    title: string;
    command: string;
    arguments?: unknown[];
  }

  export class CodeAction {
    title: string;
    kind?: CodeActionKind;
    diagnostics?: Diagnostic[];
    isPreferred?: boolean;
    disabled?: { readonly reason: string };
    edit?: WorkspaceEdit;
    command?: Command;
    constructor(title: string, kind?: CodeActionKind);
  }

  export class MarkdownString {
    value: string;
    isTrusted?: boolean;
    constructor(value?: string);
    appendMarkdown(value: string): MarkdownString;
    appendCodeblock(value: string, language?: string): MarkdownString;
  }

  export class Hover {
    contents: MarkdownString | MarkdownString[];
    range?: Range;
    constructor(contents: MarkdownString | MarkdownString[], range?: Range);
  }

  export interface TextLine {
    readonly lineNumber: number;
    readonly text: string;
    readonly range: Range;
  }

  export interface TextDocument {
    readonly uri: Uri;
    readonly fileName: string;
    readonly languageId: string;
    readonly lineCount: number;
    readonly version?: number;
    readonly isDirty?: boolean;
    lineAt(line: number): TextLine;
    getText(range?: Range): string;
  }

  export interface TextEditor {
    readonly document: TextDocument;
    readonly selection: { active: Position };
  }

  export interface StatusBarItem extends Disposable {
    text: string;
    tooltip?: string;
    command?: string;
    show(): void;
    hide(): void;
  }

  export interface OutputChannel extends Disposable {
    appendLine(value: string): void;
    show(preserveFocus?: boolean): void;
  }

  export interface WorkspaceFolder {
    readonly uri: Uri;
    readonly name: string;
  }

  export interface WorkspaceConfiguration {
    get<T>(section: string, defaultValue: T): T;
    update?(section: string, value: unknown, configurationTarget?: ConfigurationTarget | boolean): Thenable<void>;
  }

  export interface Webview {
    html: string;
  }

  export interface WebviewPanel extends Disposable {
    readonly viewType: string;
    title: string;
    readonly webview: Webview;
    reveal(viewColumn?: ViewColumn, preserveFocus?: boolean): void;
  }

  export interface ExtensionContext {
    readonly subscriptions: Disposable[];
    readonly extensionPath: string;
  }

  export interface CodeActionContext {
    readonly diagnostics: readonly Diagnostic[];
  }

  export interface CodeActionProvider {
    provideCodeActions(
      document: TextDocument,
      range: Range,
      context: CodeActionContext
    ): CodeAction[] | undefined;
  }

  export interface HoverProvider {
    provideHover(document: TextDocument, position: Position): Hover | undefined;
  }

  export namespace languages {
    export function createDiagnosticCollection(name?: string): DiagnosticCollection;
    export function registerCodeActionsProvider(
      selector: string | { language: string },
      provider: CodeActionProvider,
      metadata?: { providedCodeActionKinds?: readonly CodeActionKind[] }
    ): Disposable;
    export function registerHoverProvider(
      selector: string | { language: string },
      provider: HoverProvider
    ): Disposable;
  }

  export namespace commands {
    export function registerCommand(command: string, callback: (...args: any[]) => any): Disposable;
  }

  export interface MessageOptions {
    modal?: boolean;
    detail?: string;
  }

  export namespace window {
    export const activeTextEditor: TextEditor | undefined;
    export function createStatusBarItem(alignment?: StatusBarAlignment, priority?: number): StatusBarItem;
    export function createOutputChannel(name: string): OutputChannel;
    export function showInformationMessage(message: string, ...items: string[]): Thenable<string | undefined>;
    export function showInformationMessage(
      message: string,
      options: MessageOptions,
      ...items: string[]
    ): Thenable<string | undefined>;
    export function showWarningMessage(message: string, ...items: string[]): Thenable<string | undefined>;
    export function showWarningMessage(
      message: string,
      options: MessageOptions,
      ...items: string[]
    ): Thenable<string | undefined>;
    export function showErrorMessage(message: string, ...items: string[]): Thenable<string | undefined>;
    export function showErrorMessage(
      message: string,
      options: MessageOptions,
      ...items: string[]
    ): Thenable<string | undefined>;
    export function showTextDocument(doc: TextDocument, options?: { preview?: boolean }): Thenable<TextEditor>;
    export function createWebviewPanel(
      viewType: string,
      title: string,
      showOptions: ViewColumn | { viewColumn: ViewColumn; preserveFocus?: boolean },
      options?: { enableScripts?: boolean; retainContextWhenHidden?: boolean }
    ): WebviewPanel;
    export function showQuickPick<T extends { label: string; description?: string; detail?: string }>(
      items: readonly T[],
      options?: { placeHolder?: string; title?: string }
    ): Thenable<T | undefined>;
  }

  export namespace workspace {
    export const textDocuments: readonly TextDocument[];
    export const workspaceFolders: readonly WorkspaceFolder[] | undefined;
    export function getConfiguration(section?: string): WorkspaceConfiguration;
    export function onDidOpenTextDocument(listener: (doc: TextDocument) => unknown): Disposable;
    export function onDidSaveTextDocument(listener: (doc: TextDocument) => unknown): Disposable;
    export function onDidCloseTextDocument(listener: (doc: TextDocument) => unknown): Disposable;
    export function openTextDocument(options: { content: string; language?: string }): Thenable<TextDocument>;
  }
}
