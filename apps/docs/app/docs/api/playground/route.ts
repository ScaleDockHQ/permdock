import { handlePlaygroundRequest } from "@/lib/playground/request";

export function POST(request: Request): Promise<Response> {
  return handlePlaygroundRequest(request);
}
