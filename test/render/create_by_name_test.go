package render

import "testing"

const createByNameYAML = "../../platform/security/create-by-name.yaml"

// The IAM compiler writes a Deny limited to names on a create as a Deny on those names alone, since a
// create's authorization request carries no name (console-api/internal/iamcompile). This admission policy
// is what makes that Deny hold: it asks the authorizer again, as the requester, with the new object's name,
// for every claim kind an IAM principal creates. A change that drops it, narrows what it matches, or stops
// it refusing lets a principal create a resource its policy denies by name.
func TestCreateByName_AdmissionAsksAgainWithTheName(t *testing.T) {
	p := yamlDoc(t, createByNameYAML, "ValidatingAdmissionPolicy", "openinfra-create-by-name")
	mustContain(t, "create-by-name policy", p,
		"failurePolicy: Fail",
		"apiGroups: [openinfra.dev, iam.openinfra.dev]", "operations: [CREATE]", `resources: ["*"]`,
		// the account-qualified identities IAM policy decides (iamcompile.IsAccountIdentity)
		"request.userInfo.username.matches('^openinfra:[0-9]{12}:.+')",
		"authorizer.requestResource.name(object.metadata.name).check('create')",
		"variables.decision.allowed()")

	b := yamlDoc(t, createByNameYAML, "ValidatingAdmissionPolicyBinding", "openinfra-create-by-name")
	mustContain(t, "create-by-name binding", b, "policyName: openinfra-create-by-name", "validationActions: [Deny]")
}
