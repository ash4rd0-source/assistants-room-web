window.ROOM_CONFIG = {
  supabaseUrl: "https://yjuuvqnkorbvtvxdymnx.supabase.co",
  // Publishable key only. Never put a service-role/secret key in the browser.
  supabasePublishableKey: "sb_publishable_fT05x_adXV8wmAy8mnGGeg_jnQ0kCbR",
  adminFunction: "room-admin",
  pushFunction: "send-push"
  // No VAPID key here: the send-push function self-provisions its key pair
  // server-side and the app fetches the public key from it.
};
