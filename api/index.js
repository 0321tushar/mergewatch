import { getServerlessApp } from '../dist/server/runtime.js';

export default async function handler(req, res) {
  const app = await getServerlessApp();
  return app(req, res);
}
