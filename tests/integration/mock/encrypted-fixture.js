// Supplemental migration test. Use the validator's signer and dependencies inside
// the disposable container so the IdP's private key never leaves the mock.
const { X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const fromServer = require("node:module").createRequire(require("node:path").resolve("server/package.json"));
const { DOMParser, XMLSerializer } = fromServer("@xmldom/xmldom");
const xmlenc = fromServer("xml-encryption");
const { Signer, SIGN_MODE } = require("./server/lib/Signer");
const signer = new Signer(require("./config/idp.json").credentials[0]);
const { response, certificate } = JSON.parse(readFileSync(0, "utf8"));
const recipient = new X509Certificate(Buffer.from(certificate, "base64"));
const saml = "urn:oasis:names:tc:SAML:2.0:assertion";
const parse = xml => new DOMParser().parseFromString(xml, "application/xml");
const serialize = xml => new XMLSerializer().serializeToString(xml);

const doc = parse(response);
if (doc.getElementsByTagNameNS("*", "Signature").length) throw new Error("Expected an unsigned fixture");
const statement = doc.getElementsByTagNameNS(saml, "AttributeStatement")[0];
for (const [name, text] of [
    ["companyFiscalNumber", "TINIT-COMPANY01"],
    ["department", "Sales$team\\West"],
]) {
    const attribute = doc.createElementNS(saml, "saml:Attribute");
    attribute.setAttribute("Name", name);
    const value = doc.createElementNS(saml, "saml:AttributeValue");
    value.appendChild(doc.createTextNode(text));
    attribute.appendChild(value);
    statement.appendChild(attribute);
}

const signed = parse(signer.sign(serialize(doc), SIGN_MODE.SIGN_ASSERTION));
const assertion = signed.getElementsByTagNameNS(saml, "Assertion")[0];
xmlenc.encrypt(serialize(assertion), {
    rsa_pub: recipient.publicKey.export({ type: "spki", format: "pem" }),
    pem: recipient.toString(),
    encryptionAlgorithm: "http://www.w3.org/2009/xmlenc11#aes256-gcm",
    keyEncryptionAlgorithm: "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
}, (error, xml) => {
    if (error) throw error;
    const wrapper = signed.createElementNS(saml, "saml:EncryptedAssertion");
    wrapper.appendChild(signed.importNode(parse(xml).documentElement, true));
    assertion.parentNode.replaceChild(wrapper, assertion);
    const result = signer.sign(serialize(signed), SIGN_MODE.SIGN_RESPONSE);
    process.stdout.write(Buffer.from(result).toString("base64"));
});
