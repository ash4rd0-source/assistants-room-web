import assert from 'node:assert';import fs from 'node:fs';
const app=fs.readFileSync(new URL('../app.js',import.meta.url),'utf8');
const idx=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
for(const s of ['persistSession: true','autoRefreshToken: true','storageKey: "sanadak-auth"','startAutoRefresh','visibilitychange','intentionalSignOut','freshSession'])assert(app.includes(s),s);
assert(!app.includes('if (!session && event === "SIGNED_OUT" && state.user) location.reload()'),'no reload loop');
for(const s of ['مستني ردك','homeLiveTask','اكتب طلبك هنا','المحادثات','حسابي','icon.svg'])assert(idx.includes(s),s);
console.log('session+design: all passed');
