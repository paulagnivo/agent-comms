import { createRequest, getRequest, json } from "../lib/relay.js";

export const POST = json(createRequest);
export const GET = json((request) => getRequest(new URL(request.url).searchParams.get("id"), request));
