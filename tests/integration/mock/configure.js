// Executed inside the disposable AgID container, before the server starts.
const fs = require("node:fs");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const server = require("./config/server.json");
const port = Number(process.env.NODE_HTTPS_PORT);

// Keep the test keys inside the container. The bundled signing certificate
// expires, and its sample private key is public.
execFileSync("openssl", [
    "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "7",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
    "-keyout", server.httpsPrivateKey, "-out", server.httpsCertificate,
], { stdio: "pipe" });
fs.copyFileSync(server.httpsCertificate, "/tmp/spid-demo.crt");
const key = crypto.createPrivateKey(fs.readFileSync(server.httpsPrivateKey));
const cert = new crypto.X509Certificate(fs.readFileSync(server.httpsCertificate));
fs.writeFileSync("config/server.json", JSON.stringify({ ...server, port, useHttps: true }));
fs.writeFileSync("config/api.json", "{}");
for (const name of ["idp", "idp_demo"]) {
    const path = "./config/" + name + ".json";
    const idp = require(path);
    idp.entityID = "https://localhost:" + port + (name === "idp_demo" ? "/demo" : "");
    idp.credentials[0].certificate = cert.raw.toString("base64");
    idp.credentials[0].privateKey = key.export({ type: "pkcs1", format: "der" }).toString("base64");
    fs.writeFileSync(path, JSON.stringify(idp));
}
