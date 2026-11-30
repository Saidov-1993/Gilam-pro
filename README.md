# GILAM PRO API

Railway deployment uchun backend fayllari.

## Fayllar
- `server.js` — API server
- `package.json` — Node.js bog‘liqliklari va start buyrug‘i

## Railway Variables
Quyidagi maxfiy o‘zgaruvchilarni Railway Variables bo‘limida kiriting:
- `JWT_SECRET` — kamida 32 belgidan iborat tasodifiy maxfiy qiymat
- `ADMIN_USERNAME` — direktor uchun login
- `ADMIN_PASSWORD` — direktor uchun kuchli, kamida 10 belgili parol
- `ADMIN_NAME` — ixtiyoriy, masalan `Bosh direktor`
- `DB_FILE` — masalan `/data/gilam-pro.sqlite`

SQLite ma’lumotlari saqlanib qolishi uchun Railway Volume yarating va uni `/data` manziliga ulang. `DB_FILE=/data/gilam-pro.sqlite` deb belgilang.

Deploy tugagach, `/health` manzilini ochib API holatini tekshiring.

**Muhim:** haqiqiy mijoz ma’lumotlarini kiritishdan oldin zaxira nusxa va sinovlarni bajaring.
