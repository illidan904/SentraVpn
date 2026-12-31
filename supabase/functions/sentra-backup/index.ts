import { handleSupabaseBackupRequest, type SupabaseBackupEnv } from './handler.ts';

declare const Deno: {
  env: {
    get(key: string): string | undefined;
  };
  serve(handler: (req: Request) => Promise<Response> | Response): void;
};

function readEnv(): SupabaseBackupEnv {
  return {
    PRIMARY_WORKER_URL: Deno.env.get('PRIMARY_WORKER_URL'),
    STATIC_EDGE_INTELLIGENCE_URL: Deno.env.get('STATIC_EDGE_INTELLIGENCE_URL'),
    UPSTASH_REDIS_REST_URL: Deno.env.get('UPSTASH_REDIS_REST_URL'),
    UPSTASH_REDIS_REST_TOKEN: Deno.env.get('UPSTASH_REDIS_REST_TOKEN'),
    TURSO_DATABASE_URL: Deno.env.get('TURSO_DATABASE_URL'),
    TURSO_AUTH_TOKEN: Deno.env.get('TURSO_AUTH_TOKEN'),
  };
}

Deno.serve((request: Request) => handleSupabaseBackupRequest(request, readEnv()));
