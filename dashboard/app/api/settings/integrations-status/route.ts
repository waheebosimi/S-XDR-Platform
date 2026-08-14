import { coreRequest } from "@/app/api/_lib/core";
export async function GET() { return coreRequest("/settings/integrations-status"); }
