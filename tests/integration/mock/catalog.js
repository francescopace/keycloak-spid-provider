// Only expose test IDs and expectations. Test definitions may also contain signing material.
const suites = require("./config/test.json");
const cases = name => Object.entries(suites[name].cases)
    .map(([id, test]) => ({id, description: test.description}));
console.log(JSON.stringify({
    responses: cases("test-suite-1"),
    logout: cases("test-logout"),
    attributeAuthority: cases("test-suite-aa-1").length
}));
