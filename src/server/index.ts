import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './app.js';
import { TraceStore } from './store/traceStore.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const staticDir = path.resolve(__dirname, '../client');

const PORT = Number(process.env.PORT || 3002);
const HOST = process.env.HOST || '0.0.0.0';

const server = createApp(new TraceStore(), staticDir);

server.listen(PORT, HOST, () => {
  console.log(`LLM Wiretap & Guardrails QA Studio running at http://${HOST}:${PORT}`);
});
