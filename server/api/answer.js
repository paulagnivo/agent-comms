import { addAnswer, getAnswers, json } from "../lib/relay.js";

const id = (request) => new URL(request.url).searchParams.get("id");
export const POST = json((request) => addAnswer(request, id(request)));
export const GET = json((request) => getAnswers(id(request), request));
