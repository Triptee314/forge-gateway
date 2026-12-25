import * as grpc from "@grpc/grpc-js";
import * as protoLoader from "@grpc/proto-loader";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";

// Where the shared contracts live on your laptop.
const here = path.dirname(fileURLToPath(import.meta.url));
const PROTO_ROOT = path.resolve(here, "../../forge-contracts/proto");

// Read the .proto files and turn them into something we can call.
const definition = protoLoader.loadSync(
  [
    "forge/tracker/v1/tracker_service.proto",
    "forge/identity/v1/identity_service.proto",
  ],
  {
    includeDirs: [PROTO_ROOT],
    keepCase: true, // keep field names exactly as the contract writes them
    enums: String,  // show enums as names such as "TASK_STATE_TODO"
    longs: String,
    defaults: true,
  }
);
const pkg = grpc.loadPackageDefinition(definition) as any;

const insecure = grpc.credentials.createInsecure(); // fine on your laptop

// After a service restarts it may get a new address. Look the name up again quickly, and retry soon.
const channelOptions = {
  "grpc.dns_min_time_between_resolutions_ms": 2000,
  "grpc.initial_reconnect_backoff_ms": 1000,
  "grpc.max_reconnect_backoff_ms": 5000,
};

export const tracker = new pkg.forge.tracker.v1.TrackerService(
  process.env.TRACKER_ADDR ?? "127.0.0.1:9002",
  insecure,
  channelOptions
);
export const identity = new pkg.forge.identity.v1.IdentityService(
  process.env.IDENTITY_ADDR ?? "127.0.0.1:9001",
  insecure,
  channelOptions
);

// Call one method, and return the answer as a Promise.
// "headers" travel with the call, like the token and the correlation id.
export function call<T = any>(
  client: any,
  method: string,
  request: object,
  headers: Record<string, string> = {}
): Promise<T> {
  const metadata = new grpc.Metadata();
  for (const [key, value] of Object.entries(headers)) metadata.set(key, value);
  if (!headers["x-correlation-id"]) metadata.set("x-correlation-id", randomUUID());

  return new Promise((resolve, reject) => {
    client[method](
      request,
      metadata,
      { deadline: Date.now() + 5000 }, // give up after 5 seconds
      (err: grpc.ServiceError | null, response: T) =>
        err ? reject(err) : resolve(response)
    );
  });
}