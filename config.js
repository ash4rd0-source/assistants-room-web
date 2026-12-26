window.ROOM_CONFIG = {
  supabaseUrl: "https://yjuuvqnkorbvtvxdymnx.supabase.co",
  // Publishable key only. Never put a service-role/secret key in the browser.
  supabasePublishableKey: "sb_publishable_fT05x_adXV8wmAy8mnGGeg_jnQ0kCbR",
  adminFunction: "room-admin",
  pushFunction: "send-push",
  // VAPID *public* key: safe in the browser by design. The private key lives
  // only in Supabase Edge Function secrets (VAPID_PRIVATE_KEY).
  vapidPublicKey: "BKJE-fHGcQtLUVigWuf7A5OOiQcpKX3xGGJe-OtHZOAzAhK9fQLriceVdnVe4utLAHpbI78sdUoTXBuWXzlDLJI"
};
