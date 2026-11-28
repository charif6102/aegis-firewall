import { loadConfig } from "./config.ts";
import { createApp } from "./server.ts";

const cfg = loadConfig();
const app = createApp(cfg);
app.server.listen(cfg.port, () => {
  process.stdout.write(
    JSON.stringify({ level: "info", logger: "aegis.bff", msg: "listening", port: cfg.port, controlPlane: cfg.controlPlaneUrl }) + "\n",
  );
});
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => {
    app.close().then(() => process.exit(0));
  });
}
