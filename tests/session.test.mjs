import assert from 'node:assert';import fs from 'node:fs';
const app=fs.readFileSync(new URL('../app.js',import.meta.url),'utf8');
const idx=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const s of ['persistSession: true','autoRefreshToken: true','storageKey: "sanadak-auth"','startAutoRefresh','visibilitychange','intentionalSignOut','freshSession'])assert(app.includes(s),s);
assert(!app.includes('if (!session && event === "SIGNED_OUT" && state.user) location.reload()'),'no reload loop');
for(const s of ['مستني ردك','homeLiveTask','الغرف','شغلي','المساعدين','الإعدادات','icon.svg'])assert(idx.includes(s),s);
// دخلة خفيفة: تحميل خفيف أول حاجة، والدخول مخفي لحد ما يتأكد مفيش جلسة محفوظة
assert(idx.includes('id="splashView"'),'splash present');
assert(idx.indexOf('id="splashView"')<idx.indexOf('id="authView"'),'splash before auth');
assert(/id="authView" class="auth card" hidden/.test(idx),'auth hidden at first paint');
assert(idx.includes('جارٍ تجهيز تجربتك'),'splash loading text');
for(const s of ['function showAuth','splashView','access_token'])assert(app.includes(s),s);
console.log('session+design: all passed');

assert(!idx.includes('splash-rings'),'no heavy splash rings');
assert(idx.includes('دخلة خفيفة مباشرة'),'light entry wording');
for(const s of ['sanadak-last-place','saveReadingPlace','readLastPlace'])assert(app.includes(s),s);
