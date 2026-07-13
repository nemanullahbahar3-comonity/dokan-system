# Dokan Backend

د افغانستان د دوکاندارۍ سیستم Backend — د Cloud Sync لپاره

## د Render.com ډیپلوی لارښود

1. دا فولډر GitHub repository ته پورته کړئ
2. Render.com کې نوی Web Service جوړ کړئ
3. Build Command: `npm install`
4. Start Command: `npm start`
5. Environment Variable: `JWT_SECRET=your-secret-key`

## د API Endpoints

- `GET /api/health` - د سرور روغتیا
- `POST /api/auth/register` - ثبت
- `POST /api/auth/login` - ننوتل
- `GET /api/auth/users` - کاروونکي
- `POST /api/auth/subuser` - فرعي یوزر
- `GET /api/sync/all/:shopId` - ټول ډیټا
- `POST /api/sync/push/:shopId` - ډیټا لیږل
