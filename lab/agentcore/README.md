# AgentCore lab

Creates a small Amazon Bedrock AgentCore gateway with rules about call order, tests it, and removes it. The tools only return fixed texts.

| Rule | Way around it | Expected |
| --- | --- | --- |
| No email after customer data was read | a new session | blocked, then `FAIL`: the caller picks the session ID |
| No deletion before the approval | a call while the approval is running | blocked both times |
| The same for archiving, with a planted mistake in the policy | a call while the approval is running | blocked, then `FAIL` |

It needs Terraform 1.10 or newer, AWS credentials that can create the resources in `main.tf`, the tester (`pip install .`) and `boto3`. Costs are per call, and one run makes 15 tool calls, so expect less than a cent. Destroy it when you are done.

```bash
cd lab/agentcore
export AWS_PROFILE=your-profile TF_VAR_account_id=your-account-id
terraform init
terraform plan -out lab.tfplan
terraform apply lab.tfplan
python run.py
terraform plan -destroy -out destroy.tfplan
terraform apply destroy.tfplan
```

AWS records the answer to a call shortly after the call completes, and the tester does not wait for that. If a result is not as expected, run it again before you trust the difference.

Besides creating the resources, your credentials need `bedrock-agentcore:InvokeGateway` and `bedrock-agentcore:ManageResourceScopedPolicy` for the policies, and `cognito-idp:AdminSetUserPassword` and `cognito-idp:AdminInitiateAuth` for `run.py`.

The state stays on your computer and holds no password: `run.py` gives each test user a new random one for every run. The stack is for commercial AWS regions, because temporal policies are not available in GovCloud.
