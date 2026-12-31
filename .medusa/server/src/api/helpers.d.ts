import { MedusaRequest, MedusaResponse } from "@medusajs/framework/http";
import { AdminMfaService } from "../services/mfa-service";
export declare function getMfaService(req: MedusaRequest): AdminMfaService;
export declare function getAuthenticatedUserId(req: MedusaRequest): string | null;
export declare function getUserEmail(req: MedusaRequest, userId: string): Promise<string | null>;
export declare function handleMfaError(res: MedusaResponse, err: any): MedusaResponse;
