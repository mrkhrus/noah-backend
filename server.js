// Local development entry point: `npm start` (Vercel uses api/index.js).
const app = require('./app');
const port = process.env.PORT || 8787;
app.listen(port, () => console.log(`NOAH backend listening on http://localhost:${port}`));
