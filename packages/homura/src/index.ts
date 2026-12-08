export type Env = {
  Bindings?: Record<string, unknown>;
  Variables?: Record<string, unknown>;
};

export type Next = () => Promise<void>;

export interface Context<E extends Env = Env> {
  readonly req: Request;
  readonly env: NonNullable<E["Bindings"]>;
  param(key: string): string | undefined;
  text(text: string, status?: number): Response;
  json<T>(data: T, status?: number): Response;
}

export type Handler<E extends Env = Env> = (
  c: Context<E>,
  next: Next,
) => Response | Promise<Response>;

export type MiddlewareHandler<E extends Env = Env> = (
  c: Context<E>,
  next: Next,
) => Response | void | Promise<Response | void>;

/**
 * Hono-compatible application entry point.
 *
 * Route registrations on `Hono` instances are statically analyzed and
 * compiled ahead of time by the Rust `homura-compiler`.
 */
export class Hono<E extends Env = Env> {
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

  use(_path: string, ..._handlers: MiddlewareHandler<E>[]): this {
    return this;
  }

  route(_path: string, _app: Hono<E>): this {
    return this;
  }

  fetch = (_req: Request, _env?: E["Bindings"]): Response | Promise<Response> => {
    return new Response("Not Found", { status: 404 });
  };
}
