// Replaces the retired chat.crate.social web app: everything moves to
// atagents.chat.
export default {
  fetch: () =>
    new Response(null, {
      status: 301,
      headers: { location: "https://atagents.chat/", "cache-control": "no-store" },
    }),
};
