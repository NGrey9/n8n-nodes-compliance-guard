import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');
const srcNodesDir = path.join(rootDir, 'src', 'nodes');
const distNodesDir = path.join(rootDir, 'dist', 'nodes');

const ASSET_EXTENSIONS = new Set(['.svg', '.png', '.json']);

function copyNodeAssets(sourceDir, targetDir) {
  if (!fs.existsSync(sourceDir)) return 0;
  let copied = 0;
  const entries = fs.readdirSync(sourceDir, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(sourceDir, entry.name);
    const dstPath = path.join(targetDir, entry.name);
    if (entry.isDirectory()) {
      copied += copyNodeAssets(srcPath, dstPath);
    } else if (entry.isFile() && ASSET_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
      fs.mkdirSync(targetDir, { recursive: true });
      fs.copyFileSync(srcPath, dstPath);
      copied += 1;
    }
  }
  return copied;
}

const count = copyNodeAssets(srcNodesDir, distNodesDir);
if (count === 0) {
  throw new Error('No n8n node SVG/codex assets were copied to dist/nodes.');
}
console.log(`Copied ${count} n8n node asset(s) into dist/nodes.`);
