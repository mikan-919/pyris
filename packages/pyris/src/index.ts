export type Env = {
  Bindings?: Record<string, unknown>;
  Variables?: Record<string, unknown>;
};

export type HonoOptions = {
  strict?: boolean;
};

export type Next = () => Promise<void>;

export interface HonoRequest {
  readonly raw: Request;
  readonly method: string;
  readonly url: string;
  readonly path: string;
  readonly routePath: string;
  readonly matchedRoutes: Array<{ path: string; method: string; basePath: string }>;
  param(): Record<string, string>;
  param(key: string): string | undefined;
  query(): Record<string, string>;
  query(key: string): string | undefined;
  queries(): Record<string, string[]>;
  queries(key: string): string[];
  header(): Record<string, string>;
  header(name: string): string | undefined;
  json<T = unknown>(): Promise<T>;
  text(): Promise<string>;
  arrayBuffer(): Promise<ArrayBuffer>;
  blob(): Promise<Blob>;
  formData(): Promise<FormData>;
}

export interface Context<E extends Env = Env> {
  readonly req: HonoRequest;
  readonly env: NonNullable<E["Bindings"]>;
  readonly executionCtx: unknown;
  readonly finalized: boolean;
  res: Response;
  readonly var: NonNullable<E["Variables"]>;
  param(key: string): string | undefined;
  status(code: number): void;
  header(name: string, value: string, options?: { append?: boolean }): void;
  set(key: string, value: unknown): void;
  get<T = unknown>(key: string): T;
  body(data: BodyInit | null, status?: number, headers?: Record<string, string>): Response;
  text(text: string, status?: number, headers?: Record<string, string>): Response;
  json<T>(data: T, status?: number, headers?: Record<string, string>): Response;
  html(html: string | Promise<string> | { toString(): string }, status?: number, headers?: Record<string, string>): Response | Promise<Response>;
  render(content: unknown, ...args: unknown[]): Response | Promise<Response>;
  setRenderer(renderer: (content: unknown, ...args: unknown[]) => Response | Promise<Response>): void;
  setLayout(layout: unknown): void;
  getLayout(): unknown;
  newResponse(data: BodyInit | null, arg?: number | ResponseInit, headers?: HeadersInit): Response;
  redirect(location: string, status?: number): Response;
  notFound(): Response | Promise<Response>;
}

export type Handler<E extends Env = Env> = (
  c: Context<E>,
  next: Next,
) => Response | Promise<Response>;

export type MiddlewareHandler<E extends Env = Env> = (
  c: Context<E>,
  next: Next,
) => Response | void | Promise<Response | void>;

export type NotFoundHandler<E extends Env = Env> = (
  c: Context<E>,
) => Response | Promise<Response>;

export type ErrorHandler<E extends Env = Env> = (
  err: Error,
  c: Context<E>,
) => Response | Promise<Response>;

/**
 * Hono-compatible application entry point.
 *
 * Route registrations on `Hono` instances are statically analyzed and
 * compiled ahead of time by the Rust `pyris-compiler`.
 */
export class Hono<E extends Env = Env> {
  constructor(_options?: HonoOptions) {}

  get(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  post(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  put(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  delete(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  patch(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  options(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  query(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  all(_path: string, ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>): this {
    return this;
  }

  on(
    _method: string | string[],
    _path: string | string[],
    ..._handlers: Array<Handler<E> | MiddlewareHandler<E>>
  ): this {
    return this;
  }

  use(_pathOrHandler: string | MiddlewareHandler<E>, ..._handlers: MiddlewareHandler<E>[]): this {
    return this;
  }

  basePath(_path: string): Hono<E> {
    return this;
  }

  route(_path: string, _app: Hono<E>): this {
    return this;
  }

  mount(
    _path: string,
    _handler: (req: Request, env?: E["Bindings"], executionCtx?: unknown) => Response | Promise<Response>,
  ): this {
    return this;
  }

  notFound(_handler: NotFoundHandler<E>): this {
    return this;
  }

  onError(_handler: ErrorHandler<E>): this {
    return this;
  }

  fetch = (_req: Request, _env?: E["Bindings"], _executionCtx?: unknown): Response | Promise<Response> => {
    return new Response("Not Found", { status: 404 });
  };

  request = (
    _input: RequestInfo | URL,
    _requestInit?: RequestInit,
    _env?: E["Bindings"],
    _executionCtx?: unknown,
  ): Response | Promise<Response> => {
    return new Response("Not Found", { status: 404 });
  };
}
