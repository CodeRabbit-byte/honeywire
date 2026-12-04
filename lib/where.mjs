// Where the Pi watch keeps its check-in file.
//
// Once root.cmd has installed the watch as a root system unit, it writes its
// check-in to /run/honeypot-watch, which only root can write, so a program
// running as the normal user cannot fake it. Before that (or without
// root.cmd) it runs as the normal user and writes into data/.

import fs from 'node:fs';
import path from 'node:path';

export const SYSTEM_WATCH_UNIT = '/etc/systemd/system/honeypot-watch.service';
export const SYSTEM_ALIVE_FILE = '/run/honeypot-watch/alive.json';

export const watchIsSystem = () => fs.existsSync(SYSTEM_WATCH_UNIT);
export const aliveFile = (dataDir) => (watchIsSystem() ? SYSTEM_ALIVE_FILE : path.join(dataDir, 'watch-alive.json'));
