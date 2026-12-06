import { error } from './core.js';
import { runAction } from './runner.js';

try {
  await runAction();
} catch (err) {
  error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
}
