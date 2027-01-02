// Minimal Node.js stdlib ambient types for zero-dependency strict TypeScript compilation.
declare const process: {
  cwd(): string;
  platform: string;
  env: Record<string, string | undefined>;
};

declare class Buffer {
  static byteLength(str: string, encoding?: string): number;
  toString(encoding?: string): string;
}

declare class URL {
  readonly protocol: string;
  readonly hostname: string;
  readonly port: string;
  readonly pathname: string;
  readonly search: string;
  constructor(input: string, base?: string);
}

declare module "os" {
  export function homedir(): string;
}

declare module "fs" {
  export const constants: {
    readonly X_OK: number;
  };
  export function existsSync(p: string): boolean;
  export function accessSync(p: string, mode?: number): void;
  export function statSync(p: string): { isFile(): boolean };
  export function readFileSync(p: string, encoding: "utf-8" | "utf8"): string;
}

declare module "path" {
  export const delimiter: string;
  export const sep: string;
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  export function normalize(p: string): string;
  export function relative(from: string, to: string): string;
  export function basename(p: string): string;
  export function dirname(p: string): string;
  export function isAbsolute(p: string): boolean;
}

declare module "child_process" {
  export interface ExecFileOptions {
    maxBuffer?: number;
    timeout?: number;
    env?: Record<string, string | undefined>;
  }
  export interface ChildProcess {
    stdin?: {
      end(data?: string): void;
    } | null;
  }
  export function execFile(
    file: string,
    args: readonly string[],
    options: ExecFileOptions,
    callback: (error: Error | null, stdout: string, stderr: string) => void
  ): ChildProcess;
}

declare module "http" {
  export interface IncomingMessage {
    statusCode?: number;
    on(event: "data", listener: (chunk: string | Buffer) => void): this;
    on(event: "end", listener: () => void): this;
  }
  export interface ClientRequest {
    on(event: "error", listener: (err: Error) => void): this;
    on(event: "timeout", listener: () => void): this;
    destroy(error?: Error): void;
    write(chunk: string): boolean;
    end(): void;
  }
  export interface RequestOptions {
    hostname?: string;
    port?: number;
    path?: string;
    method?: string;
    headers?: Record<string, string | number>;
    timeout?: number;
  }
  export function request(
    options: RequestOptions,
    callback: (res: IncomingMessage) => void
  ): ClientRequest;
}

declare module "https" {
  import type { ClientRequest, IncomingMessage, RequestOptions } from "http";
  export function request(
    options: RequestOptions,
    callback: (res: IncomingMessage) => void
  ): ClientRequest;
}
