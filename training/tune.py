#!/usr/bin/env python3
"""Fine-tune a local model on your own decisions, and hand it to Ollama.

Everything runs on this computer. The examples hold rows of your hosts'
inventories, and a tuned model can repeat what it was trained on: treat the
adapter and the tuned model as private as the environment folder.

Four steps, each its own word (docs/TRAINING.md walks through them):

  tune.py train  --data train.jsonl --out run1      a LoRA adapter (needs a GPU for an 8B model)
  tune.py merge  --out run1                         the base model with the adapter folded in
  tune.py gguf   --out run1 --llama-cpp <folder>    one GGUF file Ollama can load
  tune.py ollama --out run1 --like <model>          the Modelfile, and "ollama create"

The data comes from:  whitehat decisions -env <folder> -export train.jsonl -part train
Score the result with: whitehat eval -env <folder> -models <name> -part test
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys

DEFAULT_BASE = "fdtn-ai/Foundation-Sec-1.1-8B-Instruct"
TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


def die(msg):
    print("tune.py: " + msg, file=sys.stderr)
    sys.exit(1)


def load_examples(path):
    """Reads the JSON lines "whitehat decisions -export" writes."""
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                msgs = json.loads(line)["messages"]
                roles = [m["role"] for m in msgs]
                for m in msgs:
                    if not isinstance(m["content"], str):
                        raise ValueError("content is not text")
            except (ValueError, KeyError, TypeError) as e:
                die(f"{path}, line {n}: not an example ({e})")
            if len(msgs) < 2 or roles[-1] != "assistant":
                die(f"{path}, line {n}: an example ends with the assistant's answer")
            out.append(msgs)
    return out


def load_model(base, dtype=None, **kw):
    """from_pretrained, under either name the dtype argument has had."""
    from transformers import AutoModelForCausalLM

    # Weights in the safetensors format only: the older pickled format can
    # carry code that runs when it is loaded.
    kw.setdefault("use_safetensors", True)
    if dtype is None:
        return AutoModelForCausalLM.from_pretrained(base, **kw)
    try:
        return AutoModelForCausalLM.from_pretrained(base, dtype=dtype, **kw)
    except TypeError:
        return AutoModelForCausalLM.from_pretrained(base, torch_dtype=dtype, **kw)


def encode(tok, msgs, max_tokens):
    """One example as token ids and labels. Only the answer is learned: the
    labels of everything before it are -100, which the loss skips."""
    prompt = tok.apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True)
    full = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=False)
    if not full.startswith(prompt):
        die("the base model's chat template does not put the answer at the end; this script cannot mask the prompt for it")
    p = tok(prompt, add_special_tokens=False)["input_ids"]
    a = tok(full[len(prompt):], add_special_tokens=False)["input_ids"]
    if tok.eos_token_id is not None and (not a or a[-1] != tok.eos_token_id):
        a.append(tok.eos_token_id)
    if tok.bos_token_id is not None and (not p or p[0] != tok.bos_token_id):
        p = [tok.bos_token_id] + p
    room = max_tokens - len(a)
    if room < 64:
        die("an answer is longer than --max-tokens allows")
    if len(p) > room:
        # Keep the start (the instruction and the finding) and the end (the
        # last lookups); drop the middle.
        head = min(256, room // 2)
        p = p[:head] + p[len(p) - (room - head):]
    return p + a, [-100] * len(p) + a


def cmd_train(args):
    examples = load_examples(args.data)
    if len(examples) < args.min_examples and not args.force:
        die(
            f"{args.data} holds {len(examples)} examples. Below {args.min_examples} a fine-tune learns your wording by heart "
            "and little else, and can make the model worse. Keep answering findings, and score models with "
            '"whitehat eval" meanwhile. To run anyway (to try the steps out): --force'
        )
    import torch
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoTokenizer

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    cuda = torch.cuda.is_available()
    four_bit = cuda and not args.no_4bit
    if not cuda:
        print("No CUDA GPU was found: training on the processor. That is only practical for a very small base model.")

    tok = AutoTokenizer.from_pretrained(args.base)
    if not getattr(tok, "chat_template", None):
        die(f"{args.base} has no chat template; an instruct model is needed")
    if four_bit:
        from transformers import BitsAndBytesConfig

        quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
                                   bnb_4bit_compute_dtype=torch.bfloat16)
        model = load_model(args.base, quantization_config=quant, device_map={"": 0})
        model = prepare_model_for_kbit_training(model)
    else:
        model = load_model(args.base, dtype=torch.bfloat16 if cuda else torch.float32)
        if cuda:
            model = model.cuda()
    model.gradient_checkpointing_enable()
    model.config.use_cache = False
    model = get_peft_model(model, LoraConfig(r=args.rank, lora_alpha=2 * args.rank, lora_dropout=0.05, bias="none",
                                             task_type="CAUSAL_LM", target_modules=TARGETS))
    model.print_trainable_parameters()

    data = [encode(tok, m, args.max_tokens) for m in examples]
    params = [p for p in model.parameters() if p.requires_grad]
    opt = torch.optim.AdamW(params, lr=args.lr, weight_decay=0.0)
    device = next(model.parameters()).device
    steps = 0
    model.train()
    for epoch in range(args.epochs):
        random.shuffle(data)
        total = 0.0
        for i, (ids, labels) in enumerate(data, 1):
            x = torch.tensor([ids], device=device)
            y = torch.tensor([labels], device=device)
            with torch.autocast("cuda", dtype=torch.bfloat16, enabled=cuda):
                loss = model(input_ids=x, labels=y).loss
            (loss / args.accumulate).backward()
            total += loss.item()
            if i % args.accumulate == 0 or i == len(data):
                torch.nn.utils.clip_grad_norm_(params, 1.0)
                opt.step()
                opt.zero_grad(set_to_none=True)
                steps += 1
        print(f"epoch {epoch + 1} of {args.epochs}: mean loss {total / len(data):.4f} over {len(data)} examples")

    adapter = os.path.join(args.out, "adapter")
    model.save_pretrained(adapter)
    tok.save_pretrained(adapter)
    with open(os.path.join(args.out, "run.json"), "w", encoding="utf-8") as f:
        json.dump({"base": args.base, "examples": len(examples), "epochs": args.epochs, "rank": args.rank, "lr": args.lr,
                   "steps": steps, "four_bit": four_bit}, f, indent=1)
    print(f"The adapter is in {adapter}. It holds what it learned from your inventories: keep it private.")
    print(f"Next: tune.py merge --out {args.out}")


def run_info(out):
    try:
        with open(os.path.join(out, "run.json"), encoding="utf-8") as f:
            return json.load(f)
    except OSError:
        die(f"{out} holds no finished training run (run.json); run the train step first")


def cmd_merge(args):
    import torch
    from peft import PeftModel
    from transformers import AutoTokenizer

    info = run_info(args.out)
    adapter = os.path.join(args.out, "adapter")
    merged = os.path.join(args.out, "merged")
    # Full precision on the processor: a model that was loaded in 4 bits
    # cannot have an adapter folded into it cleanly.
    print(f"Loading {info['base']} in full, on the processor. An 8B model needs about 20 GB of memory for this.")
    base = load_model(info["base"], dtype=torch.float16, low_cpu_mem_usage=True)
    model = PeftModel.from_pretrained(base, adapter).merge_and_unload()
    model.save_pretrained(merged, safe_serialization=True)
    AutoTokenizer.from_pretrained(adapter).save_pretrained(merged)
    print(f"The tuned model is in {merged}.")
    print(f"Next: tune.py gguf --out {args.out} --llama-cpp <a clone of github.com/ggml-org/llama.cpp>")


def cmd_gguf(args):
    merged = os.path.join(args.out, "merged")
    script = os.path.join(args.llama_cpp, "convert_hf_to_gguf.py")
    if not os.path.isdir(merged):
        die(f"{merged} is missing; run the merge step first")
    if not os.path.isfile(script):
        die(f"{script} is missing; --llama-cpp is a clone of https://github.com/ggml-org/llama.cpp")
    gguf = os.path.join(args.out, "model.gguf")
    subprocess.run([sys.executable, script, merged, "--outfile", gguf, "--outtype", args.outtype], check=True)
    print(f"Wrote {gguf} ({os.path.getsize(gguf) / 1e9:.1f} GB, {args.outtype}).")
    print("To make it smaller, llama.cpp's llama-quantize turns it into Q4_K_M; that is optional.")
    print(f"Next: tune.py ollama --out {args.out} --like <the Ollama model whose chat format this one shares>")


def cmd_ollama(args):
    gguf = os.path.abspath(os.path.join(args.out, "model.gguf"))
    if not os.path.isfile(gguf):
        die(f"{gguf} is missing; run the gguf step first")
    if not NAME_RE.match(args.name):
        die("--name is lowercase letters, digits, dots and dashes")
    # The chat format and the settings come from a model Ollama already runs
    # well; only the weights change.
    if args.modelfile:
        with open(args.modelfile, encoding="utf-8") as f:
            shown = f.read()
    else:
        shown = subprocess.run(["ollama", "show", "--modelfile", args.like], check=True, capture_output=True, text=True,
                               encoding="utf-8").stdout
    lines, replaced = [], False
    for line in shown.splitlines():
        if line.startswith("FROM "):
            if not replaced:
                lines.append("FROM " + gguf)
                replaced = True
            continue
        if line.startswith("#"):
            continue
        lines.append(line)
    if not replaced:
        die("no FROM line was found to replace")
    text = "\n".join(lines) + "\n"
    if "TEMPLATE {{ .Prompt }}" in text:
        die(
            f"{args.like or args.modelfile} has no chat format (its template is \"{{{{ .Prompt }}}}\"), so a model built on it "
            "would never see its instructions. For Foundation-Sec use --modelfile training/Modelfile.foundation-sec"
        )
    path = os.path.join(args.out, "Modelfile")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"Wrote {path}.")
    if args.no_create:
        print(f"Create the model yourself: ollama create {args.name} -f {path}")
        return
    subprocess.run(["ollama", "create", args.name, "-f", path], check=True)
    print(f"Ollama now has {args.name}. Score it on findings it has not seen:")
    print(f"  whitehat eval -env <folder> -models {args.name},<the model you use now> -part test")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="step", required=True)

    t = sub.add_parser("train", help="train a LoRA adapter on your examples")
    t.add_argument("--data", required=True, help='the file "whitehat decisions -export <file> -part train" wrote')
    t.add_argument("--out", required=True, help="a folder for this run")
    t.add_argument("--base", default=DEFAULT_BASE, help="the model to tune, as Hugging Face names it (default: %(default)s)")
    t.add_argument("--epochs", type=int, default=3)
    t.add_argument("--rank", type=int, default=16, help="size of the adapter")
    t.add_argument("--lr", type=float, default=1e-4)
    t.add_argument("--accumulate", type=int, default=8, help="examples per update")
    t.add_argument("--max-tokens", type=int, default=2048, help="longer examples lose the middle of their lookups")
    t.add_argument("--min-examples", type=int, default=200)
    t.add_argument("--force", action="store_true", help="train on fewer examples than --min-examples")
    t.add_argument("--no-4bit", action="store_true", help="load the base in full on the GPU (needs much more memory)")
    t.add_argument("--seed", type=int, default=42)
    t.set_defaults(fn=cmd_train)

    m = sub.add_parser("merge", help="fold the adapter into the base model")
    m.add_argument("--out", required=True)
    m.set_defaults(fn=cmd_merge)

    g = sub.add_parser("gguf", help="convert the tuned model to one GGUF file")
    g.add_argument("--out", required=True)
    g.add_argument("--llama-cpp", required=True, help="a clone of https://github.com/ggml-org/llama.cpp")
    g.add_argument("--outtype", default="q8_0", choices=["q8_0", "f16", "bf16", "f32"])
    g.set_defaults(fn=cmd_gguf)

    o = sub.add_parser("ollama", help="write the Modelfile and create the model in Ollama")
    o.add_argument("--out", required=True)
    o.add_argument("--name", default="llama-whitehat-tuned",
                   help="the tuned model's name in Ollama (default: %(default)s; a model built on Llama keeps \"llama\" at the start of its name)")
    src = o.add_mutually_exclusive_group(required=True)
    src.add_argument("--like", help="an Ollama model with the same chat format, to copy the format and settings from")
    src.add_argument("--modelfile", help="a Modelfile to copy them from instead, such as training/Modelfile.foundation-sec")
    o.add_argument("--no-create", action="store_true", help="write the Modelfile and stop")
    o.set_defaults(fn=cmd_ollama)

    args = ap.parse_args()
    if args.step == "train":
        os.makedirs(args.out, exist_ok=True)
    args.fn(args)


if __name__ == "__main__":
    main()
