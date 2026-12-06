# Teaching a local model your decisions

whitehat can score local models on what you decided, and, once you have
decided enough, fine-tune one on it. All of it runs on your computer.

## 1. Give the model its chat format

Cisco's Foundation-Sec-1.1-8B-Instruct, fetched into Ollama as a GGUF file,
arrives with no chat format: its template is the bare prompt, the system
message is dropped, and the model never sees whitehat's instructions. Check
yours:

```
ollama show --modelfile hf.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q4_K_M-GGUF
```

If it says `TEMPLATE {{ .Prompt }}`, make a model that has the format the
model was trained on (it is in the model's own `tokenizer_config.json`), and
use that name with whitehat from then on:

```
ollama create llama-foundation-sec -f training/Modelfile.foundation-sec
```

`whitehat eval` prints a note for any model it scores that has no chat format.

## 2. Score before you train

```
whitehat eval -env C:\envs\home -models llama-foundation-sec,gemma4:12b
```

It replays your recorded decisions and counts how often each model gives your
answer. Only decisions made after an investigation count, because only those
hold what the model looked up. Under 30 decisions a difference between models
is mostly chance.

## 3. Fine-tune, once you have a few hundred examples

A fine-tune on a handful of examples learns your wording by heart and can
make the model worse. `tune.py` refuses below 200 examples unless you pass
`--force`. Until then, your decisions already reach the model: whitehat shows
them to it during every investigation.

You need Python 3.10 or newer, a CUDA GPU with about 12 GB of memory for an
8B model (it is loaded in 4 bits), about 20 GB of main memory for the merge
step, 40 GB of free disk, and a clone of llama.cpp for the conversion.

```
python -m venv .venv
.venv\Scripts\pip install -r training\requirements.txt
git clone --depth 1 https://github.com/ggml-org/llama.cpp C:\llama.cpp

whitehat decisions -env C:\envs\home -export train.jsonl -part train
.venv\Scripts\python training\tune.py train  --data train.jsonl --out run1
.venv\Scripts\python training\tune.py merge  --out run1
.venv\Scripts\python training\tune.py gguf   --out run1 --llama-cpp C:\llama.cpp
.venv\Scripts\python training\tune.py ollama --out run1 --modelfile training\Modelfile.foundation-sec

whitehat eval -env C:\envs\home -models llama-whitehat-tuned,llama-foundation-sec -part test
```

- `-part train` leaves out about one finding in five. `-part test` scores on
  exactly those, so the score is about findings the tuned model has not seen.
- `train` writes a LoRA adapter: a small file of changes, with the base model
  untouched. Only the answer is learned, not the prompt.
- `merge` folds the adapter into the base model; `gguf` writes one file Ollama
  can load (8-bit, about 8.5 GB for an 8B model); `ollama` copies the chat
  format from the Modelfile and creates the model.
- Keep the tuned model only if it beats the one you use on `-part test`, with
  enough test examples to mean something.

What was tried: every step was run end to end with a small stand-in model
(135M parameters) on the processor, through to `whitehat eval` scoring the
result in Ollama. The 8B run on a GPU has the same steps and was not run by
the authors of this guide.

## Privacy

The examples hold rows of your hosts' inventories, and a tuned model can
repeat what it was trained on. Treat `train.jsonl`, the adapter and the tuned
model as private as the environment folder. Do not put them in the pool, and
do not publish them. The pool ([POOL.md](POOL.md)) carries answers in general
form only, which is not enough to train on, by design.

## Licences

Not legal advice; read the texts.

- **whitehat** and `tune.py` are open source, under Apache 2.0.
- **Foundation-Sec-1.1-8B-Instruct** is not under one open-source licence. Its
  notice says the weights are Llama 3.1, under Meta's Llama 3.1 Community
  License, and Cisco's changes are under Apache 2.0. The Llama licence allows
  use, modification and fine-tuning, and is not an OSI open-source licence: it
  comes with an acceptable use policy.
- **Using and tuning it for yourself** is within that licence.
- **Passing a tuned model on** (to collaborators, or publishing it) brings
  conditions: give a copy of the Llama 3.1 licence with it, show "Built with
  Llama", keep the notice file, and start the model's name with "Llama". That
  is why the default name here starts with `llama-`. The privacy point above
  is the stronger reason not to pass it on.
- **If you need an open-source model end to end**, use a base under Apache 2.0
  or MIT with `--base`, and a Modelfile with that model's chat format. The
  steps are the same. Score it first: a general model can do better or worse
  than a security model on your own decisions.
- PyTorch, transformers, peft and llama.cpp are open source (BSD, Apache 2.0,
  MIT).
