// Use the demo's own parser and store so it never needs access to the host.
const fs = require("node:fs");
const Database = require("./server/lib/database");
const { MetadataParser } = require("./server/lib/saml-utils");
const { localloginUser } = require("./config/idp.json");
const xml = fs.readFileSync(0, "utf8");
const metadata = new MetadataParser(xml);
const issuer = metadata.getServiceProviderEntityId();
if (!issuer || !metadata.getOrganization().displayName) {
    throw new Error("SP metadata needs an entityID and OrganizationDisplayName");
}
const database = new Database().connect();
try {
    database.setMetadata(localloginUser, 1, issuer, null, "main", process.argv[1], xml);
    if (database.getMetadata(localloginUser, issuer, "main").xml !== xml) {
        throw new Error("SP metadata import failed");
    }
    console.log("Registered " + issuer);
} finally {
    database.close();
}
