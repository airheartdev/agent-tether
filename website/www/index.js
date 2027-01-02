/** Sends www.agenttether.dev to the same page on agenttether.dev. */
export default {
	fetch(request) {
		const url = new URL(request.url);
		return Response.redirect(`https://agenttether.dev${url.pathname}${url.search}`, 301);
	}
};
