// Use the mock's cancellation response to exercise a status outside the translated catalog.
const { readFileSync } = require("node:fs");
const { Signer, SIGN_MODE } = require("./server/lib/Signer");
const signer = new Signer(require("./config/idp.json").credentials[0]);
const response = readFileSync(0, "utf8");
if (response.includes("SignatureValue") || !response.includes("ErrorCode nr25")) {
    throw new Error("Expected an unsigned cancellation response");
}
const status = response.replace("ErrorCode nr25", "ErrorCode nr999");
process.stdout.write(Buffer.from(signer.sign(status, SIGN_MODE.SIGN_RESPONSE)).toString("base64"));
