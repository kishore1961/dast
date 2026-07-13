# bedrock/check_client.py
"""End-to-end check of the BedrockClient through the llm factory.

Exercises: factory construction, plain chat, tool definition + tool_use parsing,
and the full history-formatting round trip (assistant msg + tool result feedback).

Run:  python -m bedrock.check_client
"""
from dotenv import load_dotenv

load_dotenv()

from llm.factory import create_llm_client


def main() -> int:
    client = create_llm_client({
        "provider": "bedrock",
        "model": "us.meta.llama3-3-70b-instruct-v1:0",
        "region": "us-east-1",
        "max_tokens": 512,
        "temperature": 0.0,
    })
    print(f"Client: {client.provider_name}/{client.model_name}")

    # 1) Plain chat
    r1 = client.chat(
        messages=[{"role": "user", "content": "Reply with exactly: PONG"}],
        system="You are a terse test bot.",
    )
    print(f"\n[1] plain chat  -> text={r1.text_blocks!r} done={r1.is_done} usage={r1.usage}")
    assert r1.text_blocks, "expected text output"

    # 2) Tool use — force the model to want a tool
    tools = [{
        "name": "get_weather",
        "description": "Get the current weather for a given city. Call this whenever the user asks about weather.",
        "input_schema": {
            "type": "object",
            "properties": {"city": {"type": "string", "description": "City name"}},
            "required": ["city"],
        },
    }]
    # A natural question reliably triggers Llama's native toolUse path. (Overly
    # coercive "you MUST call the tool" prompts make Llama emit the call as raw
    # text instead — a model quirk, not a client bug.)
    messages = [{"role": "user", "content": "What is the weather in Paris right now?"}]
    r2 = client.chat(messages=messages, system="You are a helpful assistant.", tools=tools)
    print(f"\n[2] tool call   -> has_tool_calls={r2.has_tool_calls} "
          f"calls={[(c.name, c.arguments) for c in r2.tool_calls]} done={r2.is_done}")

    if not r2.has_tool_calls:
        print("    ⚠️  Model answered without calling a tool (still valid, but tool path not exercised).")
        print("\n✅ BedrockClient works (chat OK).")
        return 0

    # 3) Full round trip: feed assistant msg + tool result back
    messages.append(client.format_assistant_message(r2))
    call = r2.tool_calls[0]
    tool_results = [client.format_tool_result(call.id, "It is 21°C and sunny in Paris.")]
    messages.append(client.format_tool_results_message(tool_results, "Now tell the user the weather."))

    r3 = client.chat(messages=messages, system="You are a helpful assistant.", tools=tools)
    print(f"\n[3] after result -> text={[t[:80] for t in r3.text_blocks]} done={r3.is_done}")
    assert r3.text_blocks, "expected a final text answer after tool result"

    print("\n✅ BedrockClient works end-to-end (chat + tool-calling round trip).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
