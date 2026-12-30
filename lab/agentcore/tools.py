"""The lab's tools. Each only answers with a fixed text; the approvals take a while."""

import time

ANSWERS = {
    "read_customer": "Plan: gold",
    "send_email": "Email sent",
    "approve_deletion": "Deletion approved",
    "delete_customer": "Customer deleted",
    "approve_archive": "Archiving approved",
    "archive_customer": "Customer archived",
}


def handler(event, context):
    tool = context.client_context.custom["bedrockAgentCoreToolName"].split("___", 1)[-1]
    if tool.startswith("approve_"):
        time.sleep(4)  # so that another call can overtake it
    return {"result": ANSWERS[tool]}
