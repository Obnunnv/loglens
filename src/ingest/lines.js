import fs from 'node:fs';
import readline from 'node:readline';

/** Stream a UTF-8 text file line-by-line, stripping a leading BOM. */
export async function* streamLines(filePath) {
  const input = fs.createReadStream(filePath, { encoding: 'utf8' });
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let lineNumber = 0;
  let first = true;
  try {
    for await (let line of rl) {
      if (first) {
        line = line.replace(/^\uFEFF/, '');
        first = false;
      }
      lineNumber++;
      yield { line, lineNumber };
    }
  } finally {
    rl.close();
    input.destroy();
  }
}
