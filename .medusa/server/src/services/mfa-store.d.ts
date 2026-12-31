/**
 * Concurrency-safe idempotent schema bootstrap using Medusa's PostgreSQL connection.
 */
export declare function ensureMfaTables(pg: any): Promise<void>;
