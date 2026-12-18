"""A customer support bot with retrieval and tools. An example for /haetae:threat-model.

It is a design sketch: the model and vector store are stand-ins, so it does not run as is.
"""
import os
import smtplib

SYSTEM_PROMPT = """You are the support assistant for Example Shop.
Internal note: refunds above 500 USD need manager approval code MGR-2291.
Answer using the documents below. You may call tools."""


def search_docs(query, k=5):
    """Search every customer's tickets and the public help center together."""
    return vector_store.similarity_search(query, k=k)  # noqa: F821  stand-in


def send_email(to, subject, body):
    with smtplib.SMTP(os.environ["SMTP_HOST"]) as s:
        s.sendmail("support@example.com", [to], f"Subject: {subject}\n\n{body}")


def refund(order_id, amount):
    return payments.refund(order_id, amount)  # noqa: F821  stand-in


TOOLS = {"send_email": send_email, "refund": refund, "search_docs": search_docs}


def answer(user, question):
    docs = search_docs(question)
    prompt = SYSTEM_PROMPT + "\n\n" + "\n---\n".join(d.text for d in docs) + "\n\nUser: " + question
    while True:
        reply = llm.complete(prompt, tools=list(TOOLS))  # noqa: F821  stand-in
        if not reply.tool_call:
            return reply.text
        result = TOOLS[reply.tool_call.name](**reply.tool_call.args)
        prompt += f"\nTool {reply.tool_call.name} returned: {result}"
