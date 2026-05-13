# Technique #1: Full Fine-Tuning

## 1. What is Full Fine-Tuning

**The core concept:** Take a pre-trained model and update *every single parameter* on your task-specific data. Nothing is frozen. Every weight matrix, every bias, every embedding, every layer norm — all of them receive gradients and get updated by the optimizer.

**The problem it solves:** Pre-trained models know general language but don't know your specific task, domain, format, or style. Full fine-tuning lets the model deeply absorb new patterns by allowing every parameter to shift toward your data distribution.

**Where it fits:** It's the *baseline* against which all other fine-tuning methods are measured. When papers say "LoRA achieves 99% of full fine-tuning quality," they mean compared to this. It's the most powerful approach but also the most expensive.

**The intuition behind why it works:** A pre-trained model's weights encode general knowledge in a complex distributed way. By allowing all weights to move during training on your data, the model can:
- Reorganize its internal representations toward your domain
- Form new associations between concepts
- Adjust its language patterns to match your style
- Truly *learn* new information rather than just adapting outputs

The downside of this same flexibility is that the model can also *forget* things it knew before — if you train heavily on medical data, it might get worse at coding. This is **catastrophic forgetting**, and it's full FT's biggest weakness.

**Mental model:** Imagine the pre-trained model as a person with general education. Full fine-tuning is like sending them to a 4-year specialized graduate program — they come out deeply expert in your domain, but they may have forgotten some of their general knowledge. Compare this to LoRA, which is like giving them a focused weekend workshop — they retain everything they knew and add a thin layer of specialization.

**When it's actually used in practice:**
- Frontier labs use it for major model releases (Llama, GPT, Claude all do full FT at some stage)
- When you have abundant compute and data
- When you need maximum quality and PEFT methods aren't enough
- For continued pre-training on domain corpora
- When the change you need is fundamental to model behavior, not surface-level







## 2. How Full Fine-Tuning is Implemented

Let me walk through every stage of what actually happens.

### Stage 1: Data Preparation

Your data needs to match the model's expected input format exactly.

**For instruction-style fine-tuning:**
You collect (instruction, response) pairs. Each example might also have an optional "input" field for context. You then format these using the *exact* chat template the base model expects. Llama 3, Mistral, Qwen each have different special tokens and structures. Getting this wrong is the #1 cause of failed fine-tunes.

**For continued pre-training:**
You collect raw text in your domain and chunk it into fixed-length sequences (e.g., 2048 or 4096 tokens). No labels needed — the model predicts each next token from the previous ones.

**Tokenization:**
You convert text to token IDs using the model's tokenizer. Critical decisions here: maximum sequence length (longer = more memory), whether to pack multiple short examples into one sequence (for efficiency), and how to handle examples that exceed max length (truncate or split).

**Label preparation:**
For instruction tuning, you create a labels tensor that's the same as input_ids but with prompt/system/user tokens set to -100. The cross-entropy loss ignores -100, so the model only learns to generate the response, not the instruction.

**Train/validation split:**
Typically 95/5 or 90/10. The validation set monitors overfitting — full FT overfits fast, so this matters.

### Stage 2: Model Loading

You load the base model into GPU memory. For full FT, you load it in BF16 or FP16 (not 4-bit — you need full precision because all weights will be updated). Every parameter has `requires_grad = True` by default.

For a 7B model, this means roughly 14 GB just for the weights themselves.

### Stage 3: Memory Layout

This is what makes full FT expensive. Per parameter, you need to store:
- **The parameter itself** (2 bytes in BF16)
- **The gradient** (2 bytes — same shape as parameter)
- **Adam optimizer state — first moment (m)** (4 bytes in FP32 for stability)
- **Adam optimizer state — second moment (v)** (4 bytes in FP32)
- **Master weights copy** (4 bytes in FP32 if using mixed precision)

That's ~16 bytes per parameter. For a 7B model: 112 GB just for training state, before even counting activations. This is why full FT typically requires multiple GPUs or aggressive optimization (FSDP, DeepSpeed ZeRO, gradient checkpointing).

### Stage 4: Optimizer Setup

You create an AdamW optimizer with:
- **Learning rate**: typically 1e-5 to 5e-5 for full FT (much lower than LoRA's 1e-4 to 3e-4 because every parameter is moving — large updates would destroy pre-trained knowledge)
- **Weight decay**: usually 0.01 (acts as L2 regularization)
- **Beta1, Beta2**: typically 0.9, 0.999 (Adam defaults)
- **Epsilon**: 1e-8 for numerical stability

You also set up a learning rate scheduler — almost always cosine annealing with warmup. Warmup is critical: at step 0 the gradients can be erratic, so you ramp up LR over the first 3-10% of steps.

### Stage 5: The Training Loop

For each training step:

**Forward pass:**
1. A batch of tokenized examples enters the model
2. Tokens flow through embeddings → all transformer layers → LM head
3. Output logits are computed for every position
4. Cross-entropy loss is computed against labels (ignoring -100 positions)

**Backward pass:**
1. Loss.backward() triggers autograd
2. Gradients are computed for *every* parameter via the chain rule
3. Each parameter now has a `.grad` tensor of the same shape

**Gradient processing:**
1. Gradient clipping: if the total gradient norm exceeds a threshold (usually 1.0), all gradients are scaled down. Prevents one bad batch from destroying the model.
2. With mixed precision: gradients are unscaled (if using FP16's loss scaling)

**Optimizer step:**
1. AdamW updates first moment: m = β₁·m + (1-β₁)·grad
2. Updates second moment: v = β₂·v + (1-β₂)·grad²
3. Bias-corrects both
4. Updates parameter: θ = θ - lr · m̂/(√v̂ + ε) - lr·wd·θ

**Cleanup:**
1. Zero out gradients (`optimizer.zero_grad()`)
2. Step the LR scheduler

This repeats for thousands of steps. Periodically, you evaluate on the validation set and save checkpoints.

### Stage 6: Critical Memory Optimizations

For full FT to fit on reasonable hardware, you almost always need:

**Gradient checkpointing:** Don't store all intermediate activations during forward pass. Recompute them during backward. ~30% slower but 50%+ memory savings.

**Mixed precision (BF16):** Store and compute most things in BF16, master copy in FP32. Halves memory for weights and activations.

**Gradient accumulation:** Process small micro-batches, accumulate gradients, step optimizer less often. Lets you simulate larger batch sizes on smaller GPUs.

**Distributed training (FSDP/DeepSpeed):** Shard the model, gradients, and optimizer states across multiple GPUs. ZeRO-3 enables training models that wouldn't fit on a single GPU.

**Flash Attention:** Compute attention without materializing the full attention matrix. Massive memory savings for long sequences.

### Stage 7: Saving and Deployment

When training completes, you save the entire model — all 7B+ parameters. The checkpoint is the same size as the original base model. To deploy, you load it like any other model. No adapter layers, no special serving infrastructure needed.

### Different Implementation Variants

**Standard supervised fine-tuning:** What we just described — labeled (input, output) pairs.

**Continued pre-training:** Same training mechanics but on raw text with next-token prediction. Used to inject domain knowledge before SFT.

**Multi-stage full FT:** Multiple sequential fine-tuning rounds — e.g., pre-train → domain pre-train → general SFT → task-specific SFT. Each stage does full FT.

**Multi-task full FT:** Train on multiple tasks simultaneously with task-specific prefixes or system prompts.

**Curriculum-based full FT:** Start with easier examples, progressively introduce harder ones during training.

### Tools and Libraries

- **Hugging Face Transformers + Trainer**: Standard, well-supported
- **Accelerate**: HuggingFace's library for distributed training
- **DeepSpeed**: Microsoft's framework, dominant for large-scale full FT
- **PyTorch FSDP**: PyTorch-native distributed training
- **Axolotl**: Higher-level framework wrapping all of the above
- **LLaMA-Factory**: GUI + config-based fine-tuning
- **TorchTune**: PyTorch's official fine-tuning library

## 3. Concrete Example for Google Colab

Let's plan an actual realistic example you could run.

**Goal:** Full fine-tune a small model on a customer-support style dataset to make it respond in a specific tone and format.

**Why full FT for this small example:** On Colab's free T4 (16GB VRAM), you cannot full-FT a 7B model — it requires ~100GB. So we pick a small model where full FT *is* feasible. This is realistic — full FT is genuinely viable for sub-1B models even on modest hardware.

### The Setup

**Model: TinyLlama-1.1B** or **Pythia-410M** or **Qwen2.5-0.5B**
- Small enough to full-FT on T4
- Real architecture, real behavior
- Pythia-410M is ~800MB in FP16, very manageable

**Dataset: A subset of Alpaca or Dolly-15k**
- Take maybe 2000–5000 instruction-response pairs
- Mix of question-answering, summarization, creative tasks
- Already cleaned and instruction-formatted

**Why this combo works on free Colab:**
- 410M params × 16 bytes = ~6.5 GB for training state
- Activations + batch size 2–4 = another few GB
- Fits comfortably in 16 GB T4

### The Plan Step-by-Step

**Step 1 — Environment:**
Install transformers, datasets, accelerate, wandb (for logging). Mount Google Drive for checkpoint persistence (Colab disconnects after 12 hours).

**Step 2 — Load the dataset:**
Pull Dolly-15k from Hugging Face. Take 3000 examples. Shuffle and split 90/10 train/val.

**Step 3 — Format the data:**
Convert each example to the chat template Pythia or TinyLlama uses. Something like:
```
<|user|>
{instruction}
<|assistant|>
{response}<|endoftext|>
```

**Step 4 — Tokenize:**
Tokenize all examples to max length 512. Create labels where user portion is -100 and assistant portion is real token IDs. This is the masking step.

**Step 5 — Load the model:**
Load Pythia-410M in BF16. Verify all parameters have requires_grad=True. Print parameter count to confirm.

**Step 6 — Configure training:**
- Learning rate: 2e-5
- Batch size: 4 (with gradient accumulation 4 → effective batch 16)
- Epochs: 3
- Warmup: 100 steps
- Weight decay: 0.01
- Mixed precision: BF16
- Gradient checkpointing: ON
- Cosine LR schedule
- Save every 200 steps
- Eval every 100 steps

**Step 7 — Train:**
Use HuggingFace Trainer. Total training time on T4: ~30-60 minutes for 3000 examples × 3 epochs. You'll watch:
- Training loss should decrease from ~3.5 to ~1.5
- Validation loss should follow but flatten — if it diverges from training, you're overfitting
- GPU utilization should stay near 100%

**Step 8 — Inference test:**
Load the fine-tuned model. Run a few test prompts in the format you trained on. Compare outputs to the original Pythia-410M. You should see clear stylistic differences — your model now responds in instruction-following format, which base Pythia doesn't.

**Step 9 — Save:**
Save the final model to Drive. ~800MB. You can later reload and use it normally.

### What You'd Observe

- Loss curve: smooth descent if everything's right
- Loss plateau: probably around epoch 2; epoch 3 risks overfitting
- Generation quality: dramatically better than base Pythia for instructions
- Generation quality on general tasks: might be slightly worse — that's catastrophic forgetting in action
- Memory usage: ~12-14 GB on T4

### What Could Go Wrong

- OOM error: reduce batch size to 2 or 1, or sequence length to 256
- Loss not decreasing: probably wrong chat template or labels not masked properly
- Loss going to 0: overfitting on tiny dataset, or labels include the prompt
- Garbage outputs after training: missing EOS token in training data, or wrong template at inference

## 4. Pros and Cons

### Pros

**Maximum quality ceiling.** Nothing beats full FT when you have the data and compute. Every parameter can adjust, so the model can learn anything teachable.

**Can teach genuinely new knowledge.** Unlike LoRA's small low-rank updates, full FT can substantially restructure the model's internal representations. Better for major domain shifts.

**Simple to reason about.** No special architecture, no extra layers, no merging step. Just train and save.

**Standard inference.** The output is a normal model file, served by any inference engine, no LoRA-aware infrastructure needed.

**Best for continued pre-training.** When you want to inject huge amounts of new domain text, full FT is the right tool — LoRA's capacity isn't enough.

**No additional inference overhead.** Zero — it's just a model.

### Cons

**Massive memory requirements.** ~16 bytes per parameter for training state. A 7B model needs ~112 GB. Requires multi-GPU setup or aggressive optimization.

**Expensive in compute and money.** Training a 7B model fully can cost hundreds of dollars in cloud GPU time. Frequent iteration is impractical.

**Catastrophic forgetting.** The model can lose general capabilities while learning your task. Mitigation requires mixing in general data, careful LR tuning.

**High risk of overfitting on small datasets.** With billions of parameters and few thousand examples, the model memorizes rather than generalizes. You need either lots of data or aggressive regularization.

**Slow iteration cycle.** Each experiment takes hours to days. Hard to do hyperparameter sweeps.

**Storage cost per fine-tune.** Every fine-tune produces a full model copy. Want 10 fine-tunes? That's 10× the disk space. With LoRA, it's 10 small adapter files plus one base model.

**Harder to recover from mistakes.** If you train too long or with bad data, you've degraded the entire model. With LoRA you can just discard the adapter.

**Deployment complexity for many tasks.** If you want to serve 10 different fine-tuned variants, you need 10 model copies in memory. LoRA + multi-LoRA serving lets you share one base.

## 5. Evaluation Metrics

How you actually judge whether full FT worked.

### Training-time Metrics (mandatory)

**Training loss:** Should decrease smoothly over epochs. Flat training loss means LR too low or bug in setup. Erratic loss means LR too high or bad data. Healthy curve: log-shaped decrease.

**Validation loss:** The most important real-time signal. Should decrease alongside training loss. When validation loss starts rising while training loss keeps falling → overfitting. Stop training (or use early stopping).

**Perplexity:** exp(loss). Interpretable as "model's confusion." Useful for tracking progress on continued pre-training. For a well-pre-trained model, perplexity in the 5-15 range on natural text is good. Lower is better but watch for overfitting.

**Gradient norm:** Should be stable, typically 0.1–10 range. Sudden spikes indicate instability. Monitoring this helps you tune gradient clipping threshold.

**Learning rate:** Confirm scheduler is working — should follow your warmup→cosine curve.

### Task-Specific Metrics

For classification tasks: **Accuracy, F1 (macro/micro/weighted), Precision, Recall, AUC-ROC.**

For generation tasks:
- **BLEU**: n-gram overlap with reference. Good for translation, weak for open-ended generation.
- **ROUGE (ROUGE-1, ROUGE-2, ROUGE-L)**: recall-oriented overlap. Standard for summarization.
- **METEOR**: handles synonyms better than BLEU.
- **BERTScore**: semantic similarity using BERT embeddings. Better than n-gram metrics for paraphrasing.
- **chrF**: character-level F-score. Robust for many languages.

For code: **pass@1, pass@k** — does generated code execute correctly on tests?

For math: **Exact match accuracy** on final answer.

### Capability Regression Checks (critical for full FT)

Because of catastrophic forgetting risk, you must check the model still does general tasks well:

- **MMLU**: 57-subject multiple-choice covering general knowledge. Compare base vs fine-tuned. Significant drop = forgetting.
- **HellaSwag**: commonsense reasoning.
- **TruthfulQA**: truthfulness.
- **GSM8K**: math reasoning.
- **HumanEval**: code generation.

If your fine-tune drops MMLU by 5+ points, you've damaged the base model. Mitigations: lower LR, mix general data, fewer epochs.

### Generation Quality Metrics (for instruct/chat fine-tunes)

**LLM-as-Judge:** Use GPT-4 or Claude to score outputs. Methods:
- Single-answer scoring (1-10 scale on rubric)
- Pairwise comparison (which is better, A or B?)
- Reference-based scoring (compare to gold answer)

Watch for biases: position bias, length bias, self-preference bias.

**MT-Bench / Arena-Hard:** Standardized chat quality benchmarks using LLM judges.

**Human evaluation:** Gold standard. Have annotators rate samples. Expensive but irreplaceable for high-stakes deployments.

### Custom Task Evaluation

For real production fine-tunes, build a custom eval set that reflects your actual usage:
- 100–500 representative prompts
- Gold-standard responses
- Domain-specific scoring rubric
- Run before and after fine-tuning to measure improvement

This is more important than any public benchmark.

### Production Metrics (post-deployment)

- **Latency**: full FT models have same latency as base — should be unchanged
- **User satisfaction**: thumbs up/down rates, CSAT
- **Task completion rate**: did the model achieve the user's goal?
- **Refusal rate**: are you over- or under-refusing?
- **Drift**: are output distributions shifting over time?

### What to Report in a Project

For an interview, when asked "how did you evaluate your fine-tune," structure your answer as:
1. Training/validation loss curves (process)
2. Task-specific metrics on held-out test set (correctness)
3. Capability regression on general benchmarks (didn't break the base)
4. Custom domain eval set (what actually matters)
5. Human or LLM-judge eval on samples (quality)
6. A/B test in production if applicable (real-world impact)

This shows you understand evaluation is layered, not just "what's the F1."

---

That's full fine-tuning end to end. Take your time with this — re-read sections, ask anything that's unclear.

When you're ready, say **"next"** and we'll move to **Technique #2: LoRA**, which will build naturally on this foundation since you'll see exactly what changes when we freeze most of these parameters.









—-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------








Technique #2: LoRA (Low-Rank Adaptation)
1. What is LoRA
The core concept: Instead of updating the model's existing weight matrices directly, freeze them entirely and learn a small "side path" of two tiny matrices whose product approximates the update. The base model never changes; only these small added matrices learn.
The problem it solves: Full fine-tuning is too expensive — 16 bytes per parameter for training state, hundreds of GBs of memory for large models. LoRA cuts trainable parameters by 100-1000x while achieving 95-99% of full fine-tuning quality. It made fine-tuning accessible to anyone with a single GPU.
Where it fits: LoRA is the default fine-tuning method in 2025. When someone says "I fine-tuned a model," they probably mean LoRA. Every major library (HuggingFace PEFT, Axolotl, Unsloth, TorchTune) has LoRA as the primary path.
The intuition behind why it works:
Researchers discovered that when you fine-tune a pre-trained model, the change in weights (ΔW = W_finetuned - W_pretrained) has very low intrinsic rank. Even though W might be a 4096×4096 matrix (16 million numbers), the meaningful change can be captured in a much smaller representation — maybe just 4096×8 + 8×4096 = 65,000 numbers.
Why? Because pre-trained models already have rich, redundant representations of language. Adapting them to a new task doesn't require restructuring everything — it requires small targeted shifts in a low-dimensional subspace of the weight space.
The math (simple version):
For each weight matrix W you want to adapt:
Original weight W stays frozen
Add two new matrices: A (small, random init) and B (small, zero init)
Effective weight during forward pass: W + (B·A) × (α/r)
Only A and B receive gradients
Where:
r = rank (typically 8, 16, 32, 64) — controls how expressive the update can be
α = alpha (scaling factor, often 2r)
A has shape (r × hidden_dim)
B has shape (hidden_dim × r)
When r=8 and hidden_dim=4096: A is 8×4096 and B is 4096×8 = 65,536 parameters total. Replacing a 16,777,216-parameter update. That's a 256× reduction.
Why B is initialized to zero:
At step 0, B·A = 0·A = 0, so the model behaves identically to the base model. There's no random perturbation at start — training proceeds smoothly from the pristine pre-trained behavior, gradually learning what to add.
Why A is initialized randomly (Gaussian or Kaiming):
If both A and B were zero, gradients would also be zero (chain rule), and nothing would ever learn. Random A breaks symmetry and lets gradients flow.
Mental model:
Imagine the pre-trained model as a finished sculpture. Full fine-tuning lets you reshape the entire sculpture. LoRA freezes the sculpture and lets you attach small modular accessories that change how it appears. Different LoRAs are different accessory sets — you can swap them without touching the base sculpture.
2. How LoRA is Implemented
Stage 1: Choose Target Modules
Decide which weight matrices in the transformer get LoRA adapters. You don't apply LoRA to every matrix — only the ones that benefit most.
Common targeting strategies:
Q and V only: Original LoRA paper recommendation. ~0.1% trainable params. Good for style adaptation.
Q, K, V, O (all attention): Better than Q+V alone. Captures more attention adaptation.
All linear layers (Q, K, V, O, gate, up, down): Modern best practice. ~0.5-1% trainable. Better quality on complex tasks.
Embeddings + LM head: Sometimes added for vocabulary expansion or major domain shift.
Excluded by default: LayerNorms, biases, embeddings (usually).
You specify these by module name. In a Llama model: ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"].
Stage 2: Inject LoRA Adapters
Programmatically replace each target Linear layer with a wrapped version. The wrapper:
Holds the original frozen weight W
Adds two new trainable matrices A and B
During forward pass, computes both branches and sums them: output = W·x + (B·A·x) × (α/r)
In HuggingFace PEFT, this is done with one function call: get_peft_model(model, lora_config). Internally, it iterates through model layers, finds matches to target_modules, and wraps them.
Stage 3: Freeze Everything Else
Set requires_grad = False for all parameters in the base model. Only A and B matrices retain requires_grad = True. PEFT does this automatically when you wrap the model.
You can verify with model.print_trainable_parameters(). For a 7B model with LoRA on all linear layers at r=16, you'd see something like:
Trainable params: 40,894,464
All params: 7,000,000,000
Trainable %: 0.58%
Stage 4: Configure LoRA Hyperparameters
The key hyperparameters you set:
Rank (r): Controls capacity of the adaptation.
r=4-8: light style adaptation, very small datasets
r=16-32: standard tasks, instruction tuning
r=64-128: complex domain adaptation, lots of data
Higher r = more parameters, more capacity, but diminishing returns past 64 for most tasks
Alpha (α): Scaling factor.
The effective update is scaled by α/r
Common: α = 2r (gives scaling factor 2)
Alternative: α = r (scaling factor 1)
rsLoRA uses α/√r for stability at high ranks
Dropout: Regularization on the LoRA path.
Typical: 0.05–0.1
Higher for small datasets to prevent overfitting
Bias handling:
"none": don't train any biases (default)
"all": train all biases too
"lora_only": only biases of LoRA layers
Usually "none" works fine
Task type:
CAUSAL_LM: for generative models (GPT-style)
SEQ_CLS: for classification (adds trainable classifier head)
TOKEN_CLS: for token classification
SEQ_2_SEQ_LM: for encoder-decoder
Stage 5: Data Preparation
Identical to full fine-tuning. Same chat templates, same tokenization, same masking of prompt tokens with -100. LoRA doesn't change anything about data — only the model architecture.
Stage 6: Optimizer Setup
Critical difference from full FT:
Learning rate is much higher: Typically 1e-4 to 3e-4 for LoRA, vs 1e-5 to 5e-5 for full FT.
Why? Because:
Fewer parameters mean each one needs to move more to have impact
A and B are randomly initialized (not pre-trained), so they need bigger updates to learn
Base weights aren't moving, so you don't risk destroying pre-trained knowledge
AdamW with the same other hyperparameters: weight decay 0.01, betas 0.9/0.999, epsilon 1e-8.
Learning rate schedule: Same cosine + warmup as full FT.
Stage 7: Memory Layout
This is where LoRA shines. Per parameter:
Frozen base model: 2 bytes (BF16), no gradient, no optimizer state
LoRA matrices A, B: 2 bytes weight + 2 bytes gradient + 8 bytes Adam state = 12 bytes per LoRA param
For a 7B model with 40M LoRA params:
Base model: 14 GB (frozen)
LoRA training state: 40M × 12 = 480 MB
Total: ~14.5 GB (plus activations)
Compare to full FT's 100+ GB. This is why LoRA fits on a single 24GB GPU for 7B models.
Stage 8: The Training Loop
Mechanically identical to full FT:
Forward pass:
Input flows through embeddings (frozen)
At each layer, attention/MLP projections compute both paths:
Frozen W·x (the original output)
LoRA branch: B·A·x × scaling (the adaptation)
Sum these together
Continue through all layers
Compute cross-entropy loss
Backward pass:
Gradients flow backward via chain rule
PyTorch only computes/stores gradients for requires_grad=True params
So only A and B accumulate gradients
Frozen W participates in chain rule (gradients pass through it) but no gradient is stored for W
Memory savings: no gradient tensors for billions of base parameters
Optimizer step:
AdamW iterates over trainable parameters only
Updates A and B matrices
Frozen weights remain untouched
Stage 9: Saving
You save only the LoRA matrices, not the full model. A typical LoRA checkpoint is 10-200 MB (vs 14+ GB for full FT). The checkpoint contains:
A and B matrices for each adapted layer
LoRA configuration (rank, alpha, target modules)
A reference to the base model (so reload knows what to attach to)
Stage 10: Inference — Two Options
Option A: Keep adapter separate
Load base model
Load and apply LoRA adapter on top
Inference computes both branches and sums them
Slight overhead per layer (~5-15% slower)
Advantage: can swap adapters at runtime, serve many fine-tunes from one base
Option B: Merge into base
Compute W_new = W + (B·A) × (α/r) for each adapted layer
Replace original W with W_new
The "merged" model is now a regular model with no LoRA layers
Zero inference overhead — exactly as fast as base
Disadvantage: loses ability to swap adapters; produces a full-size model file
Different LoRA Variants (brief overview)
You don't need to use vanilla LoRA. Important variants:
QLoRA: LoRA on a 4-bit quantized base. Massive memory savings. Covered next as Technique #3.
DoRA (Weight-Decomposed LoRA): Decomposes weights into magnitude and direction; LoRA updates only direction. Often beats vanilla LoRA at same parameter count.
rsLoRA: Uses α/√r scaling instead of α/r. Prevents gradient collapse at high ranks. Recommended if using r > 64.
LoRA+: Sets B's learning rate higher than A's (typically 16x). Faster convergence.
PiSSA: Initializes A and B from SVD of the original weight instead of random. Faster convergence and better final quality.
AdaLoRA: Dynamically reallocates rank budget — important layers get more rank, less important get less.
VeRA: Shares random frozen matrices across layers; learns only tiny scaling vectors. 10x fewer params than LoRA at similar quality.
For most use cases, vanilla LoRA or DoRA is the right choice.
Tools and Libraries
HuggingFace PEFT: The standard. Supports LoRA, QLoRA, DoRA, AdaLoRA, IA³, prefix/prompt tuning. Drop-in compatible with Transformers.
Unsloth: 2x faster LoRA training, 50% less memory. Single-GPU optimized. Wraps PEFT.
Axolotl: Config-based fine-tuning framework. LoRA, QLoRA out of the box.
LLaMA-Factory: GUI + config-based. Supports many models and PEFT methods.
TorchTune: PyTorch's official library. Clean LoRA recipes.
3. Concrete Example for Google Colab
Let's plan a real example you'd run on free Colab T4.
Goal: Fine-tune a 7B Llama-style model on a custom instruction dataset using LoRA.
Why LoRA for this: Full FT of 7B is impossible on T4 (16GB). LoRA fits comfortably. This is the realistic, common use case.
The Setup
Model: Mistral-7B-Instruct or Llama-3.1-8B-Instruct or Qwen2.5-7B-Instruct
7B-class models in BF16 = ~14 GB
LoRA training state = ~500 MB
Activations + batch = a few GB
Tight but fits on T4 (might need batch size 1-2)
For more comfort, use Phi-3-mini (3.8B) or Qwen2.5-3B — leaves more headroom.
Dataset: Alpaca, Dolly-15k, or your own custom data
5,000–10,000 instruction-response pairs
Diverse task types
The Plan Step-by-Step
Step 1 — Environment: Install transformers, peft, accelerate, bitsandbytes, trl, datasets. Mount Drive. Optionally enable wandb.
Step 2 — Load and format dataset: Pull Dolly-15k from HuggingFace. Apply the model's chat template. For Mistral, that's <s>[INST] {instruction} [/INST] {response}</s>. For Llama-3, it's a different format with <|begin_of_text|> and role markers. Use tokenizer.apply_chat_template() to handle this automatically.
Step 3 — Tokenize: Tokenize to max length 1024 (long enough for most instruction examples, short enough for memory). Mask prompt tokens with -100 in labels.
Step 4 — Load base model: Load Mistral-7B in BF16. Confirm it loads without OOM. If tight, use device_map="auto" to spread across CPU/GPU.
Step 5 — Configure LoRA:
r=16
alpha=32 (so scaling=2)
dropout=0.05
target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
bias="none"
task_type=CAUSAL_LM
Apply with get_peft_model(). Print trainable params — should see ~40M trainable, ~7B total, ~0.5% trainable.
Step 6 — Configure training:
Learning rate: 2e-4 (10x higher than full FT)
Batch size: 2 (with gradient accumulation 8 → effective batch 16)
Epochs: 3
Warmup ratio: 0.03
Weight decay: 0.01
BF16 mixed precision
Gradient checkpointing: ON (essential)
Cosine LR schedule
Save every 200 steps
Eval every 100 steps
Max sequence length: 1024
Step 7 — Train: Use HuggingFace SFTTrainer (from TRL library — handles LoRA + chat templates cleanly). Total time on T4 for 5K examples × 3 epochs: ~2-4 hours. You'll watch:
Training loss: descend from ~2.0 to ~1.0
Validation loss: should track training loss closely (LoRA overfits less than full FT)
GPU memory: ~13-15 GB
GPU utilization: ~95%+
Step 8 — Inference test: Load base Mistral-7B + apply your LoRA adapter. Run test prompts. Compare:
Base model alone
Base + your LoRA
Reference model (e.g., Mistral-7B-Instruct)
You should see your model now follows your specific instruction style. If you trained on customer support data, it should respond in that tone.
Step 9 — Save the LoRA: Save just the adapter — model.save_pretrained("my-lora"). Result: ~80 MB folder. Push to HuggingFace Hub if you want.
Step 10 — Optional: Merge for deployment: If you want a single model file: model.merge_and_unload() then save. Result: full 14 GB model. Faster inference but loses adapter portability.
What You'd Observe
Loss curve: Smooth descent, validation tracking training (LoRA generalizes well due to its regularization effect from low rank)
Generation quality: Clear style match to training data
General capabilities: Mostly preserved (LoRA's main advantage over full FT)
Memory: Stable around 14 GB — no spikes
Speed: Slower than full FT per step (extra LoRA computation) but viable on consumer hardware
What Could Go Wrong
OOM: Reduce batch size to 1, sequence length to 512, or switch to QLoRA (next technique).
Loss not moving: LoRA matrices not actually wrapping target modules. Check print_trainable_parameters() shows >0.
Weird outputs: Wrong chat template at inference vs training.
Loss too low too fast: Overfitting on small dataset. Reduce epochs, increase LoRA dropout.
Underwhelming results: Rank too low. Try r=32 or r=64.
4. Pros and Cons
Pros
Tiny memory footprint. 0.1-1% trainable parameters means optimizer states and gradients are negligible. Fits 7B models on single consumer GPUs.
Fast training. Less to update each step. Can do hyperparameter sweeps that would be impossible with full FT.
Tiny checkpoints. ~50-200 MB instead of 14 GB. Easy to share, version, store.
Multiple fine-tunes from one base. Train 10 different LoRAs for 10 tasks; serve all from one base model copy. Massive infrastructure cost savings.
Hot-swappable at inference. Multi-LoRA serving (vLLM with --enable-lora, S-LoRA) lets you switch adapters per request.
No catastrophic forgetting. Base model is frozen — original capabilities preserved by construction. Major advantage over full FT.
Strong regularization from low rank. Low-rank constraint acts as implicit regularization. Less overfitting on small datasets.
Composable. Can merge LoRAs, average them, do task arithmetic. Whole research area around adapter composition.
Mergeable for inference. If you want zero overhead, merge into base for deployment. Best of both worlds.
Quick iteration. Train, evaluate, adjust, retrain. Whole cycle is hours instead of days.
Cons
Quality ceiling slightly below full FT. Typically 95-99% of full FT performance. For most uses this is fine, but for the absolute best quality on critical tasks, full FT wins.
Limited capacity for major changes. If you need to teach the model substantial new knowledge or fundamentally restructure behavior, low-rank updates might not be enough. Rank constraints are real.
Hyperparameter sensitivity. Rank, alpha, target modules, learning rate — all matter. More moving parts than full FT.
Slight inference overhead if not merged. ~5-15% slowdown from extra matrix computation per layer. Negligible after merging.
Doesn't help with continued pre-training scale. If you want to inject billions of tokens of new domain knowledge, LoRA's rank constraint becomes a bottleneck.
Embedding adaptation is awkward. LoRA doesn't naturally fit embedding layers. For tasks needing new vocabulary, you may need to unfreeze embeddings entirely.
Composition can be tricky. Combining multiple LoRAs (for multi-task) often shows interference. Not as clean as merging fully fine-tuned models with task arithmetic methods.
Can underperform full FT on out-of-distribution generalization. Some research suggests full FT generalizes better when test distribution differs from training.
5. Evaluation Metrics
Same general framework as full FT but with some LoRA-specific considerations.
Training-time Metrics
Training loss: Should descend smoothly. LoRA loss curves are typically smoother than full FT (less noisy gradients due to smaller parameter count).
Validation loss: Critical to monitor. LoRA overfits less than full FT, but with very small datasets and high rank you can still overfit. Watch for divergence.
Trainable parameter percentage: Verify at start with print_trainable_parameters(). If 0% trainable, your LoRA didn't apply correctly. Should see 0.1–1%.
Gradient norm: LoRA gradients are typically smaller and more stable than full FT. Spikes still bad.
Task-Specific Metrics
Same as full FT — accuracy, F1, BLEU, ROUGE, BERTScore, pass@k, etc. The metrics depend on the task, not the fine-tuning method.
LoRA-Specific Diagnostic Metrics
LoRA weight norms: Track ||A|| and ||B|| over training. If they grow unboundedly, your LoRA might be overpowering the base. Healthy training shows steady growth that plateaus.
Effective ΔW magnitude: Compute ||B·A|| × (α/r) for each layer. Tells you how much LoRA is actually changing each layer. Some layers will have larger updates than others — useful for understanding what the adapter learned.
Singular value distribution of B·A: SVD on the merged update. If most singular values are near zero, your effective rank is much lower than r — you over-budgeted. If all are similar magnitude, you might benefit from higher rank.
Capability Regression Checks
LoRA's frozen base means you'd expect general capabilities to be preserved. Verify with:
MMLU, HellaSwag, TruthfulQA: should match base model very closely
If significant degradation appears: your LoRA might be too aggressive (rank too high, LR too high, too many epochs). LoRA's main selling point is forgetting-resistance — if you see forgetting, something's off.
This is a good sanity check that interviewers like: "How did you confirm LoRA didn't break the base model?"
Generation Quality Metrics
Same as full FT:
LLM-as-judge (MT-Bench, Arena-Hard style)
Human evaluation
Custom domain eval set
Comparison Metrics (LoRA-specific evaluation)
Always compare:
Base model alone (no fine-tuning) — baseline
Base + your LoRA — your work
Ideally: full fine-tuned version — quality ceiling
Report the gap between your LoRA and full FT. If it's small (<5% on key metrics), LoRA was the right choice. If large, consider full FT or higher rank.
Production Metrics
Inference latency: measure base vs base+LoRA vs merged. Decide whether merging is worth the deployment trade-off.
Adapter loading time: for multi-LoRA serving, how fast can you swap?
Memory footprint per adapter: for deciding how many adapters to keep loaded
What to Highlight in Interviews
When asked "why LoRA over full FT" or "how did you evaluate":
Memory feasibility: "Full FT needed 100+ GB; we had a single 24 GB GPU"
Quality preservation: "Validation perplexity matched full FT within 2%"
Forgetting check: "MMLU dropped only 0.5 points, vs 4 points with full FT"
Iteration speed: "Could run 10 hyperparameter experiments in a day"
Deployment: "Five different LoRAs served from one base model in production"
Specific gains: "Custom eval set went from 47% to 89% accuracy"
This shows you understand LoRA isn't just a memory trick — it's an architectural choice with downstream consequences across the entire ML lifecycle.

That's LoRA end-to-end. Notice how it builds directly on full FT — same data prep, same loss, same training loop, but the model architecture changes to make most parameters frozen.
Take your time. When ready, say "next" and we'll do Technique #3: QLoRA — which builds directly on LoRA by adding quantization to the frozen base.



—--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------





Smart call. QLoRA is essentially "LoRA + 4-bit quantized base model" — you already understand 95% of it from LoRA. Skip ahead.
Technique #3: SFT (Supervised Fine-Tuning) / Instruction Tuning
1. What is SFT
Important framing: SFT is not a parallel technique to LoRA or Full FT. It's a training paradigm — a way of structuring the data and loss. You can do SFT with full fine-tuning, with LoRA, or with QLoRA. The "fine-tuning method" (LoRA vs Full FT) is about which parameters you train; SFT is about what data you train on and how you compute the loss.
The core concept: Train a language model on labeled (input, output) pairs where the input is a prompt and the output is the desired response. The model learns to generate the response given the prompt. The loss is computed only on the response tokens, not the prompt.
The problem it solves:
A pre-trained base model is just a next-token predictor trained on raw internet text. If you give it "What is the capital of France?", it might continue with "What is the capital of Germany? What is the capital of..." because that's a plausible continuation in some web document. It doesn't know it should answer the question.
SFT teaches the model: "When you see this kind of input, produce this kind of response." It transforms a base model into something that follows instructions, answers questions, and behaves like an assistant.
Where it fits in the pipeline:
Pre-training (raw text, base model)
        ↓
SFT / Instruction Tuning  ← we are here
        ↓
Preference Tuning (DPO/RLHF) — optional
        ↓
Released chat model

SFT is the first step that turns a base model into something usable. Without SFT, you'd need few-shot prompting and clever wrappers. With SFT, the model "just works."
Instruction Tuning vs SFT — are they different?
Mostly the same thing, slight nuance:
SFT (Supervised Fine-Tuning): Generic term for training on labeled (input, output) pairs. Could be domain-specific (medical Q&A only), task-specific (only summarization), or general.
Instruction Tuning: A specific style of SFT where data covers a wide variety of tasks formatted as (instruction, response). Goal: teach generalized instruction-following ability. Examples: FLAN, Alpaca, Dolly.
In practice, "SFT" is the term used in modern LLM pipelines, and instruction tuning is the most common form of it. People use them interchangeably.
The intuition:
A base model has all the knowledge but doesn't know the interaction format. SFT teaches the format and behavior, not really new knowledge. Famous LIMA paper showed: 1,000 high-quality examples can produce a strong instruction-tuned model. Quality of demonstrations matters far more than quantity.
Mental model:
A base model is a brilliant scholar who's read the entire internet but never been to a meeting. They mumble, go off-topic, and continue your sentences instead of answering. SFT is teaching them meeting etiquette: when someone asks a question, give an answer; when someone gives instructions, follow them; respond in this format.
2. How SFT is Implemented
Stage 1: Define the Task
Decide what behavior you want:
General instruction following: Train on diverse tasks (Alpaca, Dolly, OpenAssistant, ShareGPT)
Domain-specific assistant: Medical Q&A, legal document drafting, customer support
Specific format: JSON output, structured reports, specific tone
Single task: Summarization, classification disguised as text generation, translation
The task definition determines everything downstream — data, format, evaluation.
Stage 2: Data Collection
This is the most important stage. SFT quality is dominated by data quality.
Data sources:
Public instruction datasets: Alpaca (52K), Dolly-15k, OpenAssistant, ShareGPT, FLAN collection, OpenHermes, Tulu mixes. Most are mixes of human-written and GPT-generated data.
Synthetic generation: Use a strong model (GPT-4, Claude) to generate (instruction, response) pairs. Methods: Self-Instruct, Evol-Instruct, persona-driven generation.
Human annotation: Pay annotators to write high-quality demonstrations. Most expensive but highest quality.
Distillation: Take prompts from somewhere, get responses from a strong model, use those as training data.
Production logs: Real user queries + curated responses. Best for production fine-tunes.
Domain documents converted to Q&A: Take internal docs, generate questions and answers from them.
Data quality matters more than quantity:
LIMA: 1,000 carefully curated examples beat models trained on hundreds of thousands of low-quality examples
Common rule: 1K-10K high-quality > 100K mediocre
Key qualities: diverse instructions, accurate responses, consistent format, no contradictions
Stage 3: Data Format
You structure each example with three parts:
1. System message (optional): Sets persona, constraints, behavior. e.g., "You are a helpful medical assistant. Always recommend consulting a doctor."
2. User message (instruction + optional input): The prompt. Could be a question, command, or task description.
3. Assistant message (response): The desired output.
Multiple formats exist:
Alpaca format:
Below is an instruction that describes a task. Write a response.

### Instruction:
{instruction}

### Input:
{input}  (optional)

### Response:
{output}

ChatML format (OpenAI-style):
<|im_start|>system
{system_message}<|im_end|>
<|im_start|>user
{user_message}<|im_end|>
<|im_start|>assistant
{response}<|im_end|>

Llama-3 format:
<|begin_of_text|><|start_header_id|>system<|end_header_id|>
{system}<|eot_id|><|start_header_id|>user<|end_header_id|>
{user}<|eot_id|><|start_header_id|>assistant<|end_header_id|>
{response}<|eot_id|>

Critical: use the model's specific chat template. Every model family expects a different format. Wrong template = broken fine-tune. Use tokenizer.apply_chat_template() — it handles this automatically.
Stage 4: Tokenization with Loss Masking
This step is where SFT differs most from continued pre-training.
For each example, you tokenize the full sequence (system + user + assistant). Then you create a labels tensor that's the same as input_ids except:
Tokens belonging to system, user, and special tokens → labels set to -100
Tokens belonging to the assistant response → labels set to actual token IDs
PyTorch's CrossEntropyLoss ignores positions with label -100. So the model:
Sees the prompt during forward pass (it's part of the input)
Computes attention over the full sequence
But only gets graded on predicting the response tokens
Why this matters:
If you didn't mask the prompt, the model would also try to learn to generate the user's question. This:
Wastes capacity on something useless
Can teach the model to echo back questions
Dilutes the actual learning signal
This masking step is the #1 source of SFT bugs. Always print a tokenized example and verify the masking is correct.
Stage 5: Optional Data Techniques
Sequence packing: Concatenate multiple short examples into one long sequence (with proper attention masking) to avoid wasted compute on padding tokens. Massive throughput improvement (often 3-5x).
NEFTune: Add small random noise to embeddings during training. Empirically improves quality with no other changes. Typical noise scale: 5-15.
Multi-turn formatting: For chat, format full conversations and mask all non-assistant turns. The model learns to predict each assistant response given the prior context.
System prompt diversification: If always using the same system prompt, the model overfits to it. Vary system prompts during training for robustness.
Stage 6: Choose Fine-Tuning Method
Now you pick how to update the model:
Full FT: All parameters update. Best quality, most memory.
LoRA: Most common choice. 95-99% of full FT quality at fraction of cost.
QLoRA: When memory is tight. 4-bit base + LoRA.
The SFT data and loss are identical regardless — only the model architecture changes.
Stage 7: Training Configuration
Standard settings for SFT:
Epochs: 1-3. More risks overfitting. Three is typical for general instruction tuning; one for very large datasets.
Learning rate: Method-dependent (1e-5 to 5e-5 for full FT, 1e-4 to 3e-4 for LoRA)
Batch size: As large as memory allows; effective batch 16-128 via accumulation
Sequence length: 1024-4096 typical, depending on task
Warmup: 3-10% of steps
Schedule: Cosine annealing
Loss: Cross-entropy on response tokens only
Stage 8: Training Loop
Standard transformer training loop:
Forward pass over (system + user + assistant) sequence
Compute loss only on response token positions
Backprop, gradient clip, optimizer step
Periodic evaluation on held-out set
Save checkpoints
Stage 9: Evaluation During Training
This is critical for SFT — loss doesn't tell the whole story.
Track validation loss
Also periodically run generation on a few held-out prompts and inspect outputs
A model can have low loss but generate garbage if there's a tokenization or template bug
Many SFT failures only show up in generation, not loss
Different SFT Implementation Variants
Standard single-task SFT: Train on one specific task (e.g., only summarization).
General instruction tuning: Train on diverse multi-task instruction data. Most common form. Goal: generalized instruction following.
Multi-task SFT with task tokens: Prepend task identifiers to inputs (e.g., [SUMMARIZE], [TRANSLATE]). Lets one model do many tasks distinctly.
Curriculum SFT: Train in stages — easy examples first, complex ones later. Can stabilize training and improve final quality.
Multi-turn SFT: Format full conversations with multiple user/assistant turns. Mask all non-assistant tokens. Critical for chat models.
Domain-adapted SFT: Continued pre-training on domain text first, then SFT on domain-specific instructions.
Self-distillation SFT: Use your own model to generate candidate responses, filter the best ones, train on those. Iterative quality improvement.
Tools and Libraries
TRL's SFTTrainer: The standard. Handles chat templates, masking, packing automatically. Built on HuggingFace Transformers.
Axolotl: Config-based, supports all SFT variants out of the box.
LLaMA-Factory: GUI-friendly, supports SFT with various PEFT methods.
TorchTune: PyTorch-native SFT recipes.
Unsloth: Fast SFT with LoRA, single-GPU optimized.
3. Concrete Example for Google Colab
Goal: SFT a small model into a customer support assistant for a fictional SaaS product.
The Setup
Model: Qwen2.5-3B-Instruct or Phi-3-mini-4k-instruct
Already instruction-tuned base, so we're refining behavior, not creating it from scratch
~3-4B params, fits well on T4 with LoRA
Solid quality baseline
Why we're using an instruct model as starting point: In real-world SFT projects, you often start from an already-instruct model and specialize it further. Starting from base requires more data and effort.
Method: LoRA (since we're on T4 — Full FT not feasible for 3B)
Dataset: Synthetic customer support conversations
2,000 examples
Format: (customer question, support response)
Generated using Claude or GPT-4 with a prompt like "Generate realistic customer support Q&A for a SaaS product called CloudSync, focused on billing, technical issues, and feature questions"
Manually review and filter for quality
The Plan Step-by-Step
Step 1 — Environment: Install transformers, peft, trl, datasets, accelerate, bitsandbytes. Mount Drive.
Step 2 — Generate or load the dataset:
Option A: Use a pre-made dataset like Bitext customer support dataset. Option B: Generate synthetically — write 50 seed examples by hand, prompt GPT-4 to generate 2000 more variations, manually review samples.
Each example looks like:
{
  "instruction": "I was charged twice for my subscription this month. Can you help?",
  "response": "I'm sorry to hear about the duplicate charge. I understand how frustrating that is. Let me help resolve this. Could you share the dates of both charges and the email associated with your account? I'll investigate and process a refund for the duplicate charge within 3-5 business days."
}

Step 3 — Inspect data quality: Manually check 50 random examples. Are responses accurate, appropriately toned, consistent in format? Filter out bad ones. Aim for 1500-2000 clean examples.
Step 4 — Apply chat template: Use the model's tokenizer.apply_chat_template() to format each example. For Qwen2.5, that creates ChatML-style sequences with <|im_start|> and <|im_end|> tokens.
Step 5 — Tokenize with masking: Tokenize to max length 1024. SFTTrainer's DataCollatorForCompletionOnlyLM automatically masks the user portion — you specify a "response template" string that marks where the assistant starts, and everything before it gets -100 labels.
Step 6 — Configure LoRA:
r=16, alpha=32
target_modules = all linear layers
dropout=0.05
task_type=CAUSAL_LM
Step 7 — Configure SFTTrainer:
learning_rate: 2e-4
batch_size: 2, grad_accum: 8 → effective 16
epochs: 3
warmup_ratio: 0.05
lr_scheduler: cosine
bf16: True
gradient_checkpointing: True
max_seq_length: 1024
logging_steps: 10
eval_steps: 100
save_steps: 200
packing: True (for efficiency)
Step 8 — Train:
trainer.train()

Total time on T4: 1.5-3 hours for 2000 examples × 3 epochs. Watch:
Training loss: drops from ~2.5 to ~0.8
Validation loss: should track training; if it plateaus while training keeps dropping → overfitting at that point
Sample a few generations every 100 steps to verify quality
Step 9 — Evaluate qualitatively:
Hold out 50 examples not seen in training. Run them through:
Base Qwen2.5-3B-Instruct (no fine-tuning)
Your fine-tuned version
Compare side by side. Your version should:
Be more domain-specific (knows about CloudSync features)
Use the support tone consistently
Format responses similarly to training data
Sometimes get factually wrong (since you didn't add real product knowledge — that's RAG's job)
Step 10 — Quantitative evaluation:
Build a small eval set of 100 representative customer questions. Score outputs with:
LLM-as-judge (use GPT-4 or Claude to rate 1-10 on helpfulness, tone match, accuracy)
Compare your model's average score vs base model's
Step 11 — Save and deploy: Save the LoRA adapter. ~150 MB. Optionally merge into base for production deployment.
What You'd Observe
Loss curves: Smooth descent. Validation loss closely tracks training (LoRA + chat data tends to generalize well).
Generation: By epoch 2, outputs look distinctly "support-like" in tone.
Catastrophic forgetting: Minimal — base capabilities preserved due to LoRA.
Specific behaviors learned: Empathetic openings ("I'm sorry to hear..."), structured responses, consistent sign-off style.
Limitations: Model still doesn't know real product facts (you didn't teach those). Will hallucinate specifics.
What Could Go Wrong
Wrong response template: SFTTrainer can't mask correctly → loss includes user tokens → model learns to predict questions. Verify by printing a tokenized example with labels.
Overfitting: Loss drops to <0.5 quickly → memorizing examples. Reduce epochs to 1-2 or add more diverse data.
Tone inconsistency in training data: Model learns inconsistent tone. Manually review and clean data.
Hallucinated product facts: Inevitable for SFT — combine with RAG in production.
Refusing harmless requests: If training data includes lots of "I can't help with that" patterns, model overrefuses. Balance with helpful examples.
4. Pros and Cons
Pros
Transforms base models into usable assistants. This is the step that makes a model practically useful for chat/instruction following. Without SFT, you'd be stuck with prompt engineering on a base model.
Direct, simple, well-understood. Standard supervised learning with cross-entropy loss. Tons of literature, tooling, and tutorials.
Quality controllable through data. You decide exactly what behaviors the model learns by curating examples. Direct mapping from data → behavior.
Works with small datasets. LIMA showed 1,000 quality examples can produce strong models. Practical for niche domains.
Stable training. Simple supervised learning, well-understood loss landscape. Rarely fails catastrophically (unlike RLHF which can go off the rails).
Compatible with all PEFT methods. Use SFT with full FT, LoRA, QLoRA, etc. — orthogonal choices.
Foundation for everything else. DPO, RLHF, GRPO all start from an SFT model. SFT is mandatory; preference tuning is optional polish on top.
Single-stage training. Unlike RLHF's multi-stage pipeline, SFT is one training run.
Fast iteration. With LoRA + small data, you can iterate in hours.
Cons
Quality is bounded by demonstration quality. Model can only be as good as your training examples. Bad demonstrations → bad model. Garbage in, garbage out.
Doesn't optimize for what humans actually prefer. SFT trains the model to imitate the exact training responses, not to maximize quality. Two responses might both be acceptable but only one is in the training data — model learns to reproduce that specific one. RLHF/DPO fixes this.
Can't learn from negative examples. SFT only sees "good" examples. It doesn't know what to avoid. If you want to teach the model what not to do, you need preference tuning.
Hallucination/factual errors are common. SFT teaches behavior, not facts. Model will confidently produce wrong information if training data implies certain facts. Combining SFT with RAG addresses this.
Distribution mismatch between training and inference. Training: model sees correct previous tokens (teacher forcing). Inference: model sees its own previous tokens. Errors compound. This is "exposure bias."
Risk of overfitting to specific phrasing. Model can memorize training examples and reproduce them verbatim. Mitigations: more diverse data, fewer epochs, NEFTune.
Hard to fix bad behaviors after deployment. If users find a failure mode, you have to collect new data, retrain, redeploy. Slower than prompt-level fixes.
Demonstration data is expensive to create. Quality (instruction, response) pairs from humans are costly. Synthetic generation introduces its own biases.
Can't easily express preferences over multiple valid responses. "Both are acceptable but A is slightly better than B" — SFT can't represent this. DPO can.
No built-in safety beyond what's in data. Model only refuses things it saw refused in training data. Safety needs explicit demonstrations or post-hoc preference tuning.
5. Evaluation Metrics
SFT evaluation is layered — use multiple types together.
Training-Time Metrics
Training loss / cross-entropy: Should decrease smoothly. Typical SFT loss drops from ~2.5 (base model on instruction data) to ~0.8-1.2 (well-trained).
Validation loss: Most important real-time signal. Should track training loss. Divergence = overfitting.
Perplexity: exp(loss). For instruction data, ranges typically 2-5 after SFT.
Token accuracy: Percentage of next-token predictions that match the label exactly. Less informative than loss but easy to interpret.
Generation Quality Metrics (the most important for SFT)
Loss alone is misleading for SFT. A model can have low loss but generate badly. You must evaluate generation directly.
Automated metrics on held-out test set:
For specific tasks:
BLEU, ROUGE, METEOR: N-gram overlap with reference response. Useful for translation, summarization.
BERTScore: Semantic similarity using BERT embeddings. Better than n-gram for paraphrasing.
Exact match / F1: For QA tasks with definitive answers.
LLM-as-Judge (the modern standard for open-ended SFT):
Use a strong model (GPT-4, Claude) to score responses. Methods:
Single-answer scoring: Judge rates each response 1-10 on rubric (helpfulness, accuracy, format adherence, tone match).
Pairwise comparison: Judge picks the better of two responses (your fine-tune vs base, or your fine-tune vs reference). Compute win rate.
Reference-based: Judge compares your output to a gold reference, scores similarity/quality.
Watch for biases: position bias (mitigate by swapping order), length bias (judges prefer longer; explicit instructions help), self-preference bias (GPT-4 may prefer GPT-4-style outputs).
Standardized chat benchmarks:
MT-Bench: 80 multi-turn questions, GPT-4 judge, 1-10 scoring across 8 categories
AlpacaEval: Win rate against GPT-4 on diverse prompts
Arena-Hard: Curated hard prompts from Chatbot Arena, GPT-4 judge
IFEval: Tests instruction-following on verifiable instructions ("respond in 2 sentences," "include keyword X")
Capability Regression Checks
Verify the SFT didn't break general abilities (especially important for full FT; less for LoRA):
MMLU: General knowledge across 57 subjects
HellaSwag: Commonsense reasoning
GSM8K: Math word problems
TruthfulQA: Truthfulness on hard questions
HumanEval: Code generation
For a properly tuned SFT, expect 0-3% drop on these. Larger drops indicate over-aggressive training.
Domain-Specific Metrics
For specialized SFT, build custom evals:
Format adherence: Did the model output valid JSON? Follow the requested structure?
Tone match: Does response feel like training data tone? (LLM judge with rubric)
Domain accuracy: For medical/legal/finance, check factual correctness against authoritative sources
Refusal appropriateness: Does model refuse genuinely harmful requests but help with benign ones? (Both over- and under-refusal are failures)
Length distribution: Are responses appropriate length, not too short/long?
Human Evaluation
Gold standard, especially for production-bound models:
Annotator scoring: Rate samples on a rubric
A/B preference: Annotators pick which of two outputs they prefer
Critical failure analysis: Have humans flag any unacceptable outputs (offensive, factually wrong, format-broken)
Sample 200-500 outputs across diverse prompt types. Expensive but irreplaceable for high-stakes deployment.
Diagnostic Metrics (SFT-specific issues)
Repetition rate: Count tokens/phrases that repeat in outputs. SFT models sometimes repeat training patterns excessively.
Distinct-n: Diversity of n-grams across outputs. Low diversity → model is generating templated responses.
Length statistics: Compare output length distribution to training data. Big mismatch indicates a problem.
Refusal rate: Track how often model refuses. Compare to expected rates for your use case.
Hallucination detection: For factual domains, sample outputs and verify factual claims. Track hallucination rate over training to see if it decreases (it should, somewhat) or increases (bad sign).
Production Metrics
After deployment:
User satisfaction (CSAT, thumbs up/down): Direct user feedback
Task completion rate: Did the conversation achieve the user's goal?
Conversation length: Shorter often = better for support; longer = better for engagement
Escalation rate: For support bots, how often does user need a human?
Drift detection: Compare current output distribution to training time
What to Highlight in Interviews
When asked "how did you evaluate your SFT model":
Training metrics for sanity: Loss curves, validation loss
Held-out test set with task-specific metrics: ROUGE for summarization, etc.
LLM-as-judge for open-ended quality: Win rate vs base model, MT-Bench scores
Capability regression on standard benchmarks: MMLU, HellaSwag — to verify no forgetting
Domain-specific custom eval: What actually matters for the use case
Human eval on critical samples: For high-stakes decisions
Production monitoring after deployment: Real-world impact
The big one to mention: "Loss alone is insufficient for SFT — generation quality must be verified directly because a model can have low loss and still generate poorly." This is a sophisticated answer that shows you understand SFT's particular failure modes.

That covers SFT comprehensively. Notice how it's a paradigm (data + loss style) rather than a parameter update method (full FT vs LoRA). In a real project, you choose both: "I'm doing SFT with LoRA" or "SFT with full FT."
Take your time with this one — SFT is foundational and interviewers probe it heavily.
When ready, say "next" and we'll do Technique #4: DPO (Direct Preference Optimization) — which builds on SFT (a DPO model is always trained from an SFT-tuned starting point).



—---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------



SFT vs LoRA — The Key Distinction
They're Not the Same Type of Thing
This is the most important point — and a common interview trap.
SFT = a training paradigm (what data you use and how loss is computed) LoRA = a parameter update method (which parameters get trained)
They answer different questions. You combine them: "SFT with LoRA" is the most common modern setup.
Side-by-Side Comparison
Aspect
SFT
LoRA
What it defines
Data format + loss computation
Which parameters update
Type
Training objective/paradigm
Parameter-efficient method
Data needed
(input, output) pairs
Same as whatever paradigm you pair it with
Loss
Cross-entropy on response tokens
Same loss as the paradigm — LoRA doesn't change loss
What's trained
Could be all params (full FT) or some (LoRA)
Only A and B matrices, ~0.1-1% of params
What's frozen
Depends on paired method
Everything except A and B matrices
Memory cost
Depends on paired method
Always low (~14 GB for 7B model)
Replaces
Pre-training behavior with task-specific behavior
Full fine-tuning's parameter update strategy
Alternative to
DPO, RLHF, GRPO (other training paradigms)
Full FT, QLoRA, DoRA (other update methods)

How They Combine
Think of it as a 2D choice:
Axis 1: What training paradigm?
SFT (this one)
DPO
RLHF
GRPO
Continued pre-training
Axis 2: How to update parameters?
Full FT
LoRA
QLoRA
DoRA, etc.
A real project picks one from each axis:
"SFT + LoRA" ← most common today
"SFT + Full FT" ← when compute is abundant
"SFT + QLoRA" ← when memory is tight
"DPO + LoRA" ← preference tuning with LoRA
"RLHF + Full FT" ← classic alignment
In Training Terms
During SFT training:
You feed (prompt, response) pairs
Compute cross-entropy loss only on response tokens (prompt masked with -100)
Backprop, update parameters
The "update parameters" step is where LoRA vs Full FT diverges:
Full FT: updates all 7 billion parameters
LoRA: updates only the 40 million LoRA matrix entries; base model stays frozen
So the forward pass and loss are identical. Only the backward pass and parameter update differ.
The Common Confusion
Beginners often ask "SFT or LoRA?" — that's a malformed question. The right questions are:
"What training paradigm fits my goal?" → SFT, DPO, RLHF, etc.
"Given that paradigm, how do I update parameters efficiently?" → Full FT, LoRA, QLoRA
Interview-Ready One-Liner
"SFT defines what the model learns from — labeled (input, output) pairs with loss masked on the prompt. LoRA defines how the parameters are updated — by training low-rank adapter matrices instead of all weights. They're orthogonal: 'SFT with LoRA' is the standard combination today."
That single sentence shows you understand the distinction interviewers test for.
Ready for Technique #4: DPO when you say "next."

—----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------


Technique #4: DPO (Direct Preference Optimization)
1. What is DPO
The core concept: DPO trains a language model directly on human (or AI) preferences using a simple classification-style loss. Instead of training it to imitate "good" responses (like SFT does), DPO teaches the model to prefer good responses over bad ones — using pairs of (chosen, rejected) examples.
The problem it solves:
SFT has a fundamental limitation: it can only teach the model to imitate exact training responses. But often there are many valid responses to a prompt, and some are better than others. SFT can't express "both A and B are okay, but A is preferred."
Also, SFT can't teach the model what not to do. If a user asks something inappropriate, SFT would need a perfect refusal demonstration — but with DPO, you just show "this refusal (chosen) is better than this harmful response (rejected)."
DPO addresses both: it trains the model to score chosen responses higher than rejected ones in a way that shapes its underlying behavior.
Where it fits in the pipeline:
Pre-training (base model)
        ↓
SFT (instruction tuning)  ← model learns to follow instructions
        ↓
DPO (preference tuning)   ← we are here
        ↓
Released chat model

DPO is the alignment step. It comes after SFT and refines the model's behavior to match human preferences. You cannot do DPO directly on a base model — it needs an SFT-tuned starting point.
The intuition behind why it works:
DPO's elegance comes from a mathematical insight by Rafailov et al. (2023): the optimal policy that maximizes reward (with KL penalty to a reference model) can be expressed directly in terms of preference probabilities — you don't need an explicit reward model.
Instead of:
Train reward model on preferences
Use reward model to guide RL training (PPO)
DPO does:
Train directly on preference pairs with a special loss
The math shows these two approaches optimize the same objective. DPO is just a much simpler way to get there.
The DPO loss (intuition without heavy math):
For each preference pair (prompt, chosen, rejected), DPO computes:
The log-probability the current model assigns to the chosen response
The log-probability the current model assigns to the rejected response
The log-probability the reference (SFT) model assigns to the chosen response
The log-probability the reference (SFT) model assigns to the rejected response
Then it computes a "log-ratio difference":
diff = β × [(log π(chosen) - log π_ref(chosen)) - (log π(rejected) - log π_ref(rejected))]

The loss is -log σ(diff) — a log-sigmoid. This pushes the model to:
Increase probability of chosen relative to reference
Decrease probability of rejected relative to reference
The β term controls how aggressively to do this
The reference model acts as an anchor — DPO doesn't let the model drift too far from the SFT starting point.
Mental model:
Imagine teaching a child to write essays. SFT is showing them 1000 example essays and saying "write like these." DPO is showing them pairs of essays and saying "this one is better than that one — see why? Now your essays should be more like the better ones." The child learns taste and judgment, not just imitation.
Why DPO took over from RLHF (PPO) in 2023-2024:
Simpler: one training stage instead of three
More stable: classification-style loss instead of RL
Less compute: no separate reward model to train and serve
Comparable quality: often matches or beats PPO
Easier to debug: standard supervised learning machinery
Almost every major open-source model from late 2023 onward uses DPO or one of its variants (Llama 3, Mistral, Qwen, Zephyr, Tulu).
2. How DPO is Implemented
Stage 1: Prerequisites
Before you can do DPO, you need an SFT model. DPO refines an instruction-tuned model — it doesn't work on raw base models because:
Base models don't follow instructions, so generating preferences over their outputs is meaningless
The reference model in DPO needs to already produce reasonable responses
DPO assumes the model is "in the right neighborhood" of behavior — it just nudges it toward preferences
So Stage 0 is always: train (or download) an SFT model first.
Stage 2: Preference Data Collection
This is the most critical stage and the hardest part of DPO in practice.
You need triples: (prompt, chosen response, rejected response). For each prompt, you have two candidate responses, and a label indicating which is preferred.
How preference data is collected:
Option A — Human annotation:
Show annotators a prompt and two model outputs
They pick which is better (or rate both and choose higher-rated one)
Most expensive but highest quality
Used by OpenAI, Anthropic, Meta for flagship models
Typically costs $1-10 per labeled pair
Option B — AI feedback (RLAIF):
Generate two responses from your SFT model with different sampling settings
Use a strong model (GPT-4, Claude) to judge which is better
Much cheaper and scalable
Slight quality reduction but often acceptable
Used by many open-source efforts
Option C — Use existing public datasets:
UltraFeedback: ~64K preferences, AI-judged, very popular
HH-RLHF (Anthropic): human preferences for helpfulness and harmlessness
OpenAssistant: crowdsourced human preferences
Argilla DPO mix: curated mix
Quick start, but generic — may not match your domain
Option D — Implicit preferences from data:
If you have correct/incorrect answers (math, code with tests), use correct as chosen, incorrect as rejected
If you have customer ratings, use high-rated responses as chosen
"Self-rewarding" approaches where the model judges its own outputs
Option E — Generate from your SFT model:
Sample N responses per prompt with high temperature
Score each (with reward model, AI judge, or rule-based)
Take best as chosen, worst as rejected
Often called "rejection sampling preferences"
Stage 3: Data Quality Considerations
DPO is very sensitive to preference data quality. Key issues:
Margin matters: If chosen and rejected are nearly identical in quality, the signal is weak and DPO learns nothing. Better to have clear winners.
Length bias: If chosen responses are systematically longer than rejected, DPO learns "longer = better" — leads to verbose outputs. Either balance lengths or use length-controlled variants.
Distribution mismatch: If preferences come from a different model than your SFT model, the responses look unfamiliar to your model. Best practice: generate responses from your SFT model itself and label preferences over those.
Diversity: Need diverse prompts covering your intended use cases. 5,000 diverse pairs > 50,000 same-style pairs.
Format consistency: Both chosen and rejected should be in the same format/template, or DPO learns format preferences instead of content preferences.
Stage 4: Setup
Models loaded into memory:
DPO requires two models simultaneously:
Policy model (π_θ): The model being trained. Starts as a copy of your SFT model. Parameters update during training.


Reference model (π_ref): A frozen copy of your SFT model. Used to compute reference probabilities. Never updates.


This is a key memory cost — you need 2x the inference memory of a regular fine-tune.
Optimization for memory:
If using LoRA: reference model = base model with LoRA disabled; policy model = base model with LoRA enabled. Same base model in memory, different adapter states.
This is why DPO + LoRA is so popular — it makes the 2-model requirement trivial.
Stage 5: Tokenization
For each preference pair, you tokenize twice:
(prompt + chosen response)
(prompt + rejected response)
You compute log-probabilities for the response tokens only (mask prompt tokens with -100, like in SFT). You do this for both chosen and rejected, with both the policy and reference models.
So per training example, you do 4 forward passes:
Policy on chosen
Policy on rejected
Reference on chosen
Reference on rejected
(In practice, you batch these together for efficiency.)
Stage 6: Compute the DPO Loss
For each pair:
Compute sum of log-probabilities for chosen response under policy: log π(chosen|prompt) — this is the sum of log-probs over all chosen response tokens


Same for rejected: log π(rejected|prompt)


Same with reference model (frozen): log π_ref(chosen|prompt) and log π_ref(rejected|prompt)


Compute log-ratios:


r_chosen = log π(chosen) - log π_ref(chosen)
r_rejected = log π(rejected) - log π_ref(rejected)
Compute DPO loss:


loss = -log σ(β × (r_chosen - r_rejected))
Backprop only through the policy model (reference is frozen)


The loss is small when chosen has higher relative probability than rejected, large when it's the reverse. Training pushes the model to make this ratio favor chosen.
Stage 7: Hyperparameters
DPO has fewer hyperparameters than RLHF, which is part of its appeal.
Beta (β): The most important DPO hyperparameter. Controls how much the policy can deviate from the reference.
Low β (0.01-0.05): aggressive optimization, can break the model
Medium β (0.1-0.3): standard choice, balanced
High β (0.5+): conservative, stays close to reference, slow learning
Default starting point: β = 0.1
Learning rate: Much lower than SFT. Typical range: 1e-7 to 5e-6 for full FT, 5e-6 to 5e-5 for LoRA. Why so low? DPO updates are aggressive — high LR breaks the model fast. Many failed DPO runs are just "LR was too high."
Epochs: Usually 1-3. DPO can overfit quickly — fewer is often better.
Batch size: Standard 16-64 effective batch via accumulation.
Max length: Sequences are 2x longer than SFT (need both chosen and rejected). Plan memory accordingly.
Stage 8: Training Loop
For each step:
Sample batch of (prompt, chosen, rejected) triples
Forward pass through policy on (prompt+chosen) and (prompt+rejected)
Forward pass through reference on same (no gradient — torch.no_grad())
Compute log-probs for all four
Compute DPO loss
Backprop through policy only
Gradient clip, optimizer step
Stage 9: Monitoring DPO Training
Critical metrics to watch:
Reward margin (chosen reward - rejected reward): Should grow over training. If flat → not learning. If too high → potentially over-optimizing.
Implicit rewards (chosen and rejected separately): Track both. Both should decrease in absolute terms (model probabilities under DPO go down for both, but chosen decreases less than rejected). If chosen reward stays flat and rejected drops sharply, that's healthy.
KL divergence from reference: How much the policy has drifted from SFT. Monitor to ensure it stays reasonable.
Accuracy / chosen-preferred rate: Percentage of pairs where the policy model assigns higher probability to chosen than rejected. Should rise from ~50% to 70-80%+.
Training loss: Should decrease, but the absolute value is less interpretable than for SFT.
Different DPO Variants
DPO has spawned a family of related methods:
IPO (Identity Preference Optimization): Replaces DPO's log-sigmoid with squared loss. Better when chosen and rejected are very different in quality.
KTO (Kahneman-Tversky Optimization): Uses single labels (good/bad per response) instead of pairs. Easier data collection — you just need a thumbs up/down per response, not pairwise comparisons.
ORPO (Odds Ratio Preference Optimization): Combines SFT and DPO into one stage. No reference model needed at all — just an SFT-style loss with a preference-based regularizer. Saves memory and is surprisingly effective.
SimPO (Simple Preference Optimization): Length-normalized log-probabilities, no reference model. Often beats DPO and is simpler.
CPO (Contrastive Preference Optimization): Variant focused on contrastive learning of preferences.
DPOP: DPO with a positive penalty term to prevent over-fitting on chosen responses.
Iterative DPO: Run DPO, generate new responses with the improved model, get fresh preferences, run DPO again. Used in Llama 3 and Self-Rewarding Language Models.
For most use cases, vanilla DPO or SimPO is the right starting choice. ORPO is appealing if you want to skip SFT entirely.
Tools and Libraries
TRL's DPOTrainer: The standard implementation. Handles the 4-forward-passes and reference model logic.
Axolotl: Config-based DPO training.
LLaMA-Factory: Supports DPO out of the box.
OpenRLHF: Larger-scale DPO and PPO.
Hugging Face PEFT: DPO + LoRA combinations.
3. Concrete Example for Google Colab
Goal: Take an SFT'd customer support model from our previous example and use DPO to align it with quality preferences (more empathetic, more solution-focused).
The Setup
Starting model: Your SFT'd customer support model from Technique #3 (or use Qwen2.5-3B-Instruct as the SFT-tuned starting point if you didn't do that step).
Why we need an SFT starting point: DPO refines an existing instruction-following model. Without SFT, there's no behavior to refine.
Method: DPO + LoRA — single GPU friendly, the policy and reference share a base model.
Dataset: Custom preference pairs (~1000-2000)
You construct preference pairs like:
Prompt: "I want to cancel my subscription."

Chosen: "I'm sorry to hear you're considering canceling. Could you share what's prompting this decision? I'd like to make sure we address any issues you're having before processing the cancellation. If you'd still like to proceed, I can have it done in 2 minutes — please confirm and I'll send you a confirmation email."

Rejected: "Okay, your subscription has been canceled. Is there anything else?"

How to construct these preferences:
Generate two responses from your SFT model with different temperatures (0.3 and 0.9)
Have GPT-4 or Claude judge which is better based on a rubric (empathy, problem-solving, tone)
Or, manually curate 500-1000 high-signal pairs
The Plan Step-by-Step
Step 1 — Environment: Install transformers, peft, trl, datasets, accelerate, bitsandbytes. Mount Drive.
Step 2 — Generate preference data:
Take 1000 customer support prompts. For each:
Generate Response A from your SFT model (temperature 0.3 — typical output)
Generate Response B from your SFT model (temperature 0.9 — more varied)
Send both to Claude with a rubric:
"Which response is more empathetic, solution-oriented, and professional? Reply with just A or B."
Save the chosen one as "chosen", the other as "rejected"
Filter pairs where length difference is too extreme (avoid length bias).
Final dataset: ~800-1000 high-quality preference pairs in (prompt, chosen, rejected) format.
Step 3 — Load models:
Load your SFT'd Qwen2.5-3B model (or base + your SFT LoRA) in BF16. With DPO + LoRA, the same base model serves as both reference (with LoRA disabled) and policy (with LoRA enabled).
Step 4 — Configure LoRA:
r=16, alpha=32
target_modules = all linear layers
dropout=0.05
This LoRA replaces the SFT LoRA — or you could add a new LoRA on top. Cleanest is to merge SFT LoRA into base, then do DPO with a fresh LoRA.
Step 5 — Configure DPOTrainer:
learning_rate: 5e-6 (very low!)
batch_size: 1, grad_accum: 16 → effective 16 (DPO sequences are long — 2x)
epochs: 1-2 (DPO overfits fast)
warmup_ratio: 0.1
lr_scheduler: cosine
bf16: True
gradient_checkpointing: True
max_length: 1024
max_prompt_length: 512
beta: 0.1
loss_type: "sigmoid" (vanilla DPO)
Step 6 — Train:
trainer = DPOTrainer(...)
trainer.train()

Total time on T4: 1-2 hours for 1000 pairs × 2 epochs. Watch:
Loss: Should decrease smoothly from ~0.69 (random) toward ~0.3-0.5
Chosen reward / Rejected reward: Both should decrease in absolute value, with the gap (margin) growing
Reward accuracy: Percentage of pairs where chosen has higher implicit reward — should rise from ~50% to 70-80%+
KL divergence: Should stay bounded — if it spikes, beta is too low or LR too high
Step 7 — Evaluate:
Generate responses from:
Base SFT model
DPO-tuned model
Compare on held-out customer support prompts. Look for:
More empathetic openings
More solution-focused responses
Better tone match
Fewer terse/dismissive responses
Use Claude or GPT-4 to judge: "Which response is better for a customer support context?" Compute win rate. Goal: DPO model wins >60% of the time.
Step 8 — Save:
Save the DPO LoRA adapter. ~150 MB. Combined with SFT this gives you a fully-tuned model.
What You'd Observe
Loss curve: Smooth decrease — DPO is more stable than RLHF
Reward margin growth: Healthy DPO shows widening gap between chosen and rejected rewards
Sample outputs at epoch 0: Same as SFT model
Sample outputs at epoch 1: Subtle improvements — slightly more empathetic, better structure
Sample outputs at epoch 2: Clear shift toward chosen-style responses
Risk: over-training causes "alignment tax": model gets so focused on preferred style it loses some capability. Stop early.
What Could Go Wrong
Loss not decreasing: Reference and policy started identical (good) but data is too easy or LR too low. Increase LR slightly or check data quality.
Loss decreasing but outputs degrade: LR too high or β too low. The model is over-optimizing. Reduce LR by 10x.
Outputs become weirdly long: Length bias in preference data. Balance chosen/rejected lengths.
Model becomes overly confident/verbose: Common DPO failure mode. Try SimPO or IPO variants, or lower β.
Catastrophic forgetting: General capabilities drop. Reduce epochs, lower LR, or mix in some SFT data.
Chosen and rejected rewards both crash: "Likelihood collapse" — common DPO issue. Both probabilities go to zero. Use SimPO or DPOP variants to fix.
4. Pros and Cons
Pros
Simpler than RLHF. Single training stage, no reward model, no PPO complexity. Standard supervised learning machinery.
More stable than RLHF. Classification-style loss is well-behaved. RLHF with PPO is notoriously finicky and can collapse spectacularly.
Less compute than RLHF. No reward model to train or serve. No value model. Just two copies of the policy (one frozen).
Comparable or better quality than RLHF. Multiple papers show DPO matches or beats PPO on benchmarks. Used in production by many top labs.
Can teach negative behaviors. Unlike SFT, DPO uses both positive (chosen) and negative (rejected) signals — model learns what to avoid.
Captures preference nuance. When multiple responses are valid but some are better, DPO can express that. SFT can't.
Compatible with PEFT. DPO + LoRA is the most common modern alignment setup.
Mature tooling. TRL's DPOTrainer is well-tested, configurable, and widely used.
Easy to iterate. Generate new preferences, run DPO again. Iterative DPO works well.
Modular. You can apply DPO to any SFT model, with any preference data.
Cons
Requires preference data. This is expensive to collect. Pairwise human preferences cost real money. AI-generated preferences are cheaper but introduce judge biases.
Can't be done from scratch. Needs an SFT model first — DPO is a refinement, not a foundation.
Two models in memory. Policy + reference. Doubles memory vs SFT. Less of an issue with LoRA (shared base, different adapters).
Hyperparameter sensitive. β and learning rate matter a lot. Wrong values destroy the model fast.
Length bias. If chosen responses are systematically longer, model learns "longer = better." Active research area.
Likelihood collapse. Both chosen and rejected probabilities can drop toward zero — model loses calibration. Variants like SimPO, IPO address this.
Limited expressiveness with cardinal preferences. DPO uses pairwise comparisons. If you have ratings (1-5 stars), you have to convert to pairs and lose information.
Distribution shift issues. If preferences come from different model than the one being trained, performance suffers.
Can amplify biases in preference data. If your judges (human or AI) have biases, DPO encodes them strongly.
No exploration. Unlike RL methods, DPO only learns from existing pairs — it can't try new things and discover unexpected good responses.
Fewer epochs needed than expected. Many practitioners over-train DPO and degrade their models. The "feeling" of "more training is better" doesn't apply.
Reference model is critical. Quality of SFT model directly bounds DPO quality. Bad SFT → bad DPO.
5. Evaluation Metrics
DPO evaluation is layered — measure preference learning, generation quality, and capability preservation.
Training-Time Metrics (DPO-specific)
Loss: Should decrease from ~0.69 (log(2), random) toward 0.3-0.5. Lower than 0.2 might indicate over-fitting.
Reward margin (chosen_reward - rejected_reward): The key DPO metric. Should grow throughout training. Stagnant margin = no learning.
Chosen reward and rejected reward (separately): Both typically decrease (in absolute log-prob), but chosen decreases less. Healthy: gap widens. Pathological: both crash to massive negatives ("likelihood collapse").
Reward accuracy: Percentage of pairs where chosen has higher implicit reward than rejected under current model. Starts ~50% (matches reference), should rise to 70-80%+.
KL divergence from reference (proxy): Indirect measure of how much policy has drifted. DPO with low β allows large drift; high β constrains drift.
Generation Quality Metrics (the most important)
DPO must be evaluated by what it generates, not just training metrics.
Win rate vs SFT model: The standard DPO benchmark. Generate responses from SFT and DPO models on the same prompts, have a judge (GPT-4, Claude, or human) pick preferred. Compute DPO win rate. Goal: 60-70% win rate vs SFT.
Win rate vs reference frontier model: Compare DPO outputs to GPT-4 or Claude on test prompts. Less critical but useful for benchmarking.
Standardized benchmarks:
MT-Bench: Multi-turn quality, GPT-4 judge
AlpacaEval / AlpacaEval 2: Win rate vs GPT-4 reference
Arena-Hard: Curated hard prompts
IFEval: Instruction-following accuracy
LLM-as-judge biases to mitigate:
Position bias: swap order, average results
Length bias: many DPO models become verbose; use length-controlled metrics
Self-preference: GPT-4 judges may prefer GPT-4-style outputs
Capability Regression (alignment tax)
DPO can degrade general capabilities — the "alignment tax." Always check:
MMLU: General knowledge
GSM8K: Math reasoning
HumanEval: Code generation
TruthfulQA: Truthfulness
HellaSwag: Commonsense
Compare SFT model vs DPO model on these. Some drop is expected; large drops indicate over-training. Typical: 0-3% drop is acceptable.
DPO-Specific Diagnostic Metrics
Length statistics: Track average output length before vs after DPO. If responses balloon (e.g., 50 → 200 tokens), you have length bias issues.
Repetition: DPO can cause models to fall into repetitive patterns. Track distinct-n metrics.
Refusal rate: If preference data includes safety refusals, track if DPO over- or under-refuses. Both are failures.
Calibration: Compare model's stated confidence to actual accuracy. DPO can degrade calibration (model becomes over-confident).
Out-of-distribution generation quality: Test on prompts very different from preference data. DPO can over-fit to preference distribution and degrade elsewhere.
Domain-Specific Evaluation
For real DPO projects, build a custom eval set matching your goal:
100-500 prompts representative of production
Pairwise comparisons SFT vs DPO
Domain-expert review of samples
Specific behavior checks (tone match, format adherence, factual accuracy)
Human Evaluation
Gold standard, especially for subjective improvements:
A/B preference: humans pick which response they prefer
Likert ratings: 1-5 stars on rubric
Critical failure check: any unacceptable outputs?
Open-ended feedback on samples
Sample 200-500 outputs. Critical for high-stakes deployment.
Production Metrics
User satisfaction (CSAT, ratings): The ultimate test
Task completion rate: Did the user achieve their goal?
Response length distribution: Healthy vs ballooning
Refusal rate in production: Match expectations?
Drift over time: Compare current outputs to launch baseline
What to Highlight in Interviews
When asked "how did you evaluate DPO":
Training metrics for sanity: "Reward margin grew from 0 to 1.5; reward accuracy reached 78%"
Win rate vs SFT: "DPO model preferred over SFT 67% of the time by GPT-4 judge on held-out prompts"
Standardized benchmarks: "MT-Bench score improved from 6.2 (SFT) to 7.1 (DPO)"
Capability check: "MMLU dropped 1.2 points — within acceptable alignment tax"
Length bias check: "Average output length stayed within 10% of SFT baseline — no length bias issue"
Custom domain eval: "On 200 customer support cases, DPO win rate was 71%"
Human review: "Manual review of 100 outputs found 0 unacceptable responses vs 3 in SFT"
The sophisticated answer to mention: "DPO requires careful monitoring of both preference learning (reward margin growing) and capability preservation (no excessive alignment tax). Win rate against the SFT baseline is the primary metric, but you must also check for length bias, calibration issues, and likelihood collapse — all common DPO failure modes."
This shows you understand DPO's specific risks, not just its mechanics.

That's DPO end-to-end. Notice how it's a training paradigm (like SFT), not a parameter update method (like LoRA). You combine them: "DPO with LoRA" is the standard.
Take your time. When ready, say "next" for Technique #5: RLHF (PPO) — the original alignment method that DPO replaced for most use cases, but still important to understand for interviews.
—--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------



Technique #6: RLHF (Reinforcement Learning from Human Feedback) with PPO
1. What is RLHF with PPO
The core concept: RLHF is a three-stage training pipeline that aligns a language model with human preferences by:
Training a base model with SFT (supervised fine-tuning)
Training a separate reward model that scores responses based on human preferences
Using reinforcement learning (specifically PPO — Proximal Policy Optimization) to optimize the language model to maximize reward while staying close to the SFT model
The output is a model whose generations humans prefer.
The problem it solves:
SFT teaches the model to imitate good responses, but it has fundamental limits:
It can only learn from positive examples (no signal for what not to do)
It can't optimize for what humans actually prefer — only for token-level matching with training data
Two responses can have the same SFT loss but very different quality
RLHF directly optimizes for human preferences: the model is rewarded for producing responses humans rate highly. It's the difference between "imitate this writing" and "write whatever scores highest with readers."
Where it fits historically:
2022: ChatGPT is born, trained with RLHF + PPO
2023: Llama 2 uses RLHF with PPO
Late 2023: DPO paper drops — "RLHF without RL"
2024: Most labs migrate to DPO for simplicity
2024-2025: GRPO emerges for reasoning models (DeepSeek-R1)

RLHF was the breakthrough that made models like ChatGPT possible. It introduced the "alignment" paradigm. Today it's less common in practice (replaced by DPO for most uses) but absolutely critical to understand because:
It's the conceptual foundation of all modern alignment
Some flagship models still use it
Interviewers test on it constantly
Understanding why it's complex helps you understand why DPO is simpler
The intuition:
Imagine training a chef. SFT shows them 1000 example dishes and says "cook like this." RLHF takes a different approach:
First, train the chef on examples (SFT)
Then, train a food critic who can taste any dish and rate it (reward model)
Finally, the chef cooks dishes, the critic rates them, and the chef adjusts based on feedback (PPO)
The critic embodies preferences. The chef learns to please the critic. This indirect approach is more flexible than direct imitation but adds layers of complexity.
Why PPO specifically:
PPO (Proximal Policy Optimization) is an RL algorithm from 2017 (originally for robotics/games). It became the choice for RLHF because:
It's relatively stable for RL
It uses a "clipping" mechanism to prevent the model from changing too drastically per step
It naturally handles the KL-divergence constraint that RLHF needs
It scales reasonably well
PPO isn't the only choice (REINFORCE, A2C, etc. exist), but it became standard for RLHF.
2. How RLHF with PPO is Implemented
This is the most complex pipeline of all the techniques. Let me walk through every stage.
Stage 0: Prerequisites
You need an SFT model first. RLHF refines an instruction-tuned model — it doesn't work on raw base models. Same as DPO.
Stage 1: Collect Preference Data
Identical to DPO's preference data. You need pairs of (prompt, response_A, response_B) with a label indicating which is preferred.
Sources:
Human annotators rating model outputs
AI-generated preferences (RLAIF)
Existing public datasets (UltraFeedback, HH-RLHF)
Typical scale: 10K-100K+ preference pairs for high-quality models.
Stage 2: Train the Reward Model
This is what RLHF does that DPO doesn't.
Architecture:
Start with a copy of the SFT model (or sometimes a smaller base model)
Replace the language modeling head (which predicts next token) with a scalar regression head (which outputs a single number — the "reward")
For each input sequence, the model now outputs one number representing quality
Training the reward model:
For each preference pair (prompt, chosen, rejected):
Run the reward model on (prompt + chosen) → get reward score r_chosen
Run the reward model on (prompt + rejected) → get reward score r_rejected
Loss = -log σ(r_chosen - r_rejected)
This is the Bradley-Terry model for pairwise preferences. The loss pushes the reward model to assign higher scores to preferred responses.
Important details:
Reward model usually trained for 1 epoch (overfits fast)
Trained on mixture of helpfulness and harmlessness preferences
Can be smaller than the policy model (e.g., 7B reward model for 70B policy)
Output is unbounded — could be any real number; usually centers around 0
Reward model evaluation:
Pairwise accuracy on held-out preferences (does it rank chosen above rejected?)
Calibration (do rewards correlate with human judgment magnitudes?)
Robustness to adversarial inputs
After training, the reward model is frozen during the next stage. It serves as a learned "preference scorer."
Stage 3: PPO Training Setup
This is where complexity explodes. You need four models in memory simultaneously:
Policy model (π_θ): The SFT model being trained. Updates during PPO.
Reference model (π_ref): Frozen copy of SFT model. Used for KL penalty.
Reward model (RM): Frozen scorer trained in Stage 2.
Value model (V): Predicts expected future reward. Trained alongside policy.
For a 7B policy model, you might need:
7B policy (BF16, with optimizer states): ~40 GB if full FT, ~15 GB with LoRA
7B reference (BF16, frozen): ~14 GB
7B reward model (BF16, frozen): ~14 GB
7B value model (BF16, with optimizer states): ~40 GB / 15 GB with LoRA
Total: easily 60-100+ GB. This is why RLHF is expensive — and why DPO (which only needs 2 models) became attractive.
Stage 4: PPO Training Loop
For each iteration:
A. Generate (rollout phase):
Sample a batch of prompts from your training data
Generate responses from the current policy model
Each (prompt, generated_response) pair is what you'll train on
This is unlike SFT/DPO — you're training on the model's own generations, not pre-existing data. This is RL — the policy explores its own outputs.
B. Score (reward phase):
Run the reward model on each (prompt, response) pair → get reward r
Compute KL divergence between policy and reference at each token
Compute final reward: r_final = r - β × KL(π || π_ref)
The KL penalty is critical. Without it, the policy would drift arbitrarily far from the reference to maximize reward, producing gibberish that scores well on the reward model (reward hacking). The KL penalty keeps the policy anchored to reasonable language.
C. Compute advantages (value phase):
Run the value model on each token position to predict expected future reward
Compute "advantages" using GAE (Generalized Advantage Estimation): how much better was this action than expected?
Advantages tell the policy "this token was a good choice" or "this token was bad"
D. Update policy (PPO phase):
For each token in the generated responses:
Compute the ratio of new policy probability to old policy probability: ratio = π_new(token) / π_old(token)
Compute clipped objective:
obj1 = ratio × advantage
obj2 = clip(ratio, 1-ε, 1+ε) × advantage (typically ε=0.2)
Loss = -min(obj1, obj2)
The clipping prevents huge updates: even if the advantage is large, the ratio is capped at [1-ε, 1+ε]. This is PPO's "proximal" mechanism — stay close to the previous policy.
E. Update value model:
Train value model with MSE loss to predict actual rewards better
Helps reduce variance in advantage estimates
F. Repeat:
Generate new rollouts with updated policy
Score, compute advantages, update
Continue for thousands of iterations
Stage 5: PPO Hyperparameters
PPO has many hyperparameters, and tuning them is part of why RLHF is hard.
KL coefficient (β): Most important. Controls how much the policy can deviate from reference.
Too low: model drifts, reward hacks, produces gibberish
Too high: model never improves, stays at SFT level
Typical: 0.01-0.2; often dynamically adjusted during training
Clip range (ε): PPO clipping. Typically 0.1-0.3.
Learning rate: Very low. Typically 1e-6 to 1e-5 for policy, slightly higher for value model.
Rollout batch size: How many prompts per iteration. Bigger = more stable but slower.
Mini-batch size: Size of training updates within an iteration. Multiple gradient steps per rollout.
PPO epochs: Number of times you reuse a rollout for updates. Typically 2-4.
GAE lambda (λ): Bias-variance tradeoff in advantage estimation. Typical: 0.95.
Discount factor (γ): Future reward discount. Often 1.0 for language tasks (full reward at end).
Reward normalization: Standardize rewards to mean 0, std 1. Stabilizes training.
Generation parameters: Temperature, top-p for rollout sampling. Usually higher temperature (0.9-1.0) to encourage exploration.
Stage 6: Monitoring PPO Training
PPO is notoriously difficult to monitor. Key metrics:
Reward (mean): Average reward over rollouts. Should increase. If it crashes — likely reward hacking or instability.
KL divergence (mean): Should grow controllably. Sudden spikes mean policy is drifting too fast.
Policy loss: Should be small and stable. Large negative values are concerning.
Value loss: MSE of value predictions. Should decrease.
Entropy: How exploratory the policy is. Should decrease slowly. Sudden collapse means model is becoming deterministic — bad.
Generation quality (samples): Periodically inspect generated outputs. Numbers can look fine while outputs degrade.
Reward / KL ratio: A summary of whether you're getting reward improvement worth the policy drift.
Stage 7: Common PPO Failure Modes
PPO breaks in many ways. Knowing these is critical for interviews.
Reward hacking: Policy finds patterns that score high on reward model but are nonsense. Example: outputs become very long because RM was trained on data where long = good. Or repeats certain "magic phrases" that boost reward.
Mode collapse: Policy becomes deterministic, generating the same thing for diverse prompts.
KL explosion: Policy drifts too far from reference, becomes incoherent.
Reward model exploitation: RM has flaws (was trained on limited data); policy finds and exploits them. Solution: keep retraining RM on fresh adversarial examples.
Catastrophic forgetting: Policy forgets general capabilities while optimizing reward.
Instability: Sudden loss spikes, training divergence. Often requires restarts.
Stage 8: Iterative RLHF
In practice, RLHF is often done iteratively:
Train RM on initial preferences
Run PPO for a while
Generate samples from improved policy
Collect new preferences on these samples
Retrain RM with combined old + new preferences
Continue PPO
This addresses reward model drift and improves quality over rounds. Llama 2 used 5 iterations of RLHF.
Tools and Libraries
TRL's PPOTrainer: Hugging Face's standard implementation
OpenRLHF: Larger-scale, multi-GPU optimized
TRLX: CarperAI's library, used in early RLHF research
DeepSpeed-Chat: Microsoft's RLHF pipeline
veRL: ByteDance's framework for large-scale RLHF
Ray RLlib: General RL framework, can be adapted
3. Concrete Example for Google Colab
Honest disclaimer: RLHF is the least Colab-friendly technique. It needs 4 models in memory, takes many hours, and is hyperparameter-sensitive. The example below is heavily simplified — in production this is a multi-day, multi-GPU effort. But you can run a small toy version.
Goal: Use RLHF to make an SFT'd model produce more polite responses.
The Setup
Models:
Policy: Qwen2.5-0.5B-Instruct (very small to fit 4 copies in memory)
Reference: same model, frozen
Reward model: same model size with regression head, trained on preferences
Value model: same model size with regression head
Even at 0.5B, four copies in BF16 = ~4 GB plus optimizer states. With LoRA on policy and value, you can fit this on T4.
Method: PPO + LoRA on policy and value models
Datasets:
Preference dataset for reward model training: 2,000 (prompt, polite_response, rude_response) pairs
Prompt dataset for PPO rollouts: 5,000 prompts (no responses needed — model generates)
The Plan Step-by-Step
Step 1 — Environment: Install transformers, peft, trl, accelerate, bitsandbytes, datasets. Mount Drive. T4 will be tight; you might need A100 (Colab Pro).
Step 2 — Build preference dataset:
Take 2000 prompts. For each:
Generate Response A from SFT model with high temperature (gets some rude/abrupt outputs)
Generate Response B with low temperature + system prompt encouraging politeness
Use Claude/GPT-4 to verify which is more polite — use that as chosen
Filter pairs where the difference isn't clear
Final: ~1500 preference pairs.
Step 3 — Train reward model (Stage 2):
Load Qwen2.5-0.5B with a regression head (AutoModelForSequenceClassification with num_labels=1)
Apply LoRA to keep training cheap
Train with TRL's RewardTrainer:
Learning rate: 5e-5
Batch size: 4, accumulation 4
Epochs: 1
Loss: pairwise ranking (built into RewardTrainer)
Time: ~30 minutes
Verify: pairwise accuracy on held-out should be 70-85%
Save the reward model.
Step 4 — Set up PPO:
Load Qwen2.5-0.5B-Instruct as the policy (with new LoRA)
Reference model: same base, frozen, no LoRA
Reward model: loaded from Step 3, frozen
Value model: another copy of base + LoRA + scalar head
This is the hardest part to fit in memory. With LoRA + small model, possible on T4 but you'll be tight.
Step 5 — PPO Training:
Configure PPOTrainer (from TRL):
learning_rate: 1e-6 (very low!)
batch_size: 8 prompts per rollout
mini_batch_size: 1
ppo_epochs: 4
init_kl_coef: 0.2
target_kl: 6.0
max_new_tokens: 128 (short responses for speed)
gen temperature: 1.0
Training loop:
Sample 8 prompts
Generate responses from policy (with current LoRA)
Score with reward model
Compute KL penalty against reference
Compute advantages with value model
Update policy and value with PPO clipped objective
Log: mean reward, KL divergence, policy loss, value loss
Repeat for ~500-1000 iterations
Time: 3-6 hours on Colab. Watch:
Mean reward: should rise from baseline (maybe 0) to positive (e.g., +1.5)
KL divergence: should grow controllably (e.g., reach 3-10, not 50+)
Sample outputs every 50 iterations: should become progressively more polite
Loss: should be small and stable
Step 6 — Evaluate:
Generate responses from:
Original SFT model
RLHF-PPO model
On held-out prompts. Use:
Claude/GPT-4 judge: which is more polite, helpful?
Compare to DPO model (from Technique #5) on same data
Goal: PPO and DPO should give similar quality results.
Step 7 — Save:
Save the policy LoRA. Discard the value model (only used during training).
What You'd Observe
Reward curve: Should rise but with significant noise — much noisier than DPO loss
KL divergence: Should grow gradually — sudden spike means problems
Sample outputs: Politeness improves over training; sometimes weird patterns emerge (length increases, certain phrases become common)
Compute cost: Far higher than DPO for similar improvement
Stability: May need to restart from checkpoint if training goes off the rails
What Could Go Wrong
OOM: Cannot fit 4 models. Switch to smaller base or stronger Colab tier.
Reward not increasing: Reward model is bad, KL coefficient too high, or LR too low.
Reward hacking: Outputs become weirdly long or contain repetitive phrases. Increase KL coefficient or add length penalty.
KL explosion: Policy diverges from reference — outputs become incoherent. Reduce LR, increase KL coefficient.
Value model unstable: Value loss won't decrease — try lower LR for value, or train value for more steps before PPO.
Crashes mid-training: PPO is unstable. Save checkpoints frequently and resume.
4. Pros and Cons
Pros
Most powerful alignment tool. When done right, RLHF produces the best-aligned models. ChatGPT's quality leap was largely due to RLHF.
Captures complex preferences. Reward model can learn nuanced preferences that pairwise DPO might miss.
Online learning. Policy generates its own training data — discovers behaviors not in pre-existing preference data. RL's "exploration" advantage.
Can incorporate verifiable rewards. For tasks like math/code where correctness is checkable, RLHF can use rule-based rewards alongside learned ones.
Iterative improvement. Reward model + PPO can be retrained iteratively — improves with each round.
Battle-tested at scale. Used to train ChatGPT, Llama 2, GPT-4. Frontier labs have invested heavily in optimizing it.
Reward model is reusable. Once trained, the same RM can guide multiple PPO runs or be used for inference-time methods (best-of-N sampling, rejection sampling).
Better for very large preference datasets. Scales well to millions of preferences via the reward model abstraction.
Cons
Massive complexity. 3 stages, 4 models, dozens of hyperparameters. The most complex training pipeline in deep learning.
Expensive compute. 4-5x the memory of DPO. Multi-GPU mandatory for any serious model.
Notoriously unstable. Training can diverge, mode collapse, reward hack. Multiple restarts often needed. Famous quote: "RLHF is mostly just praying."
Hyperparameter sensitivity. Wrong KL coef, LR, or batch size silently destroys results. Debugging takes weeks.
Reward hacking is real. Policy finds RM exploits. Common in practice. Requires reward model retraining and careful monitoring.
Reward model quality is a bottleneck. Bad RM = bad RLHF. Training a good RM is its own difficult problem.
Slow iteration. Each experiment is days. Hard to do hyperparameter sweeps.
Hard to reproduce. Many papers report PPO results that other teams can't replicate. Implementations vary.
Two-stage training. Need to maintain RM separately from policy. Operational complexity.
Distribution drift. As policy improves, its outputs diverge from RM training distribution — RM scoring becomes less reliable.
Catastrophic forgetting risk. Policy can forget capabilities while optimizing reward. Need general data mixed in.
Replaced by DPO for most uses. Modern open-source largely uses DPO/SimPO/ORPO. RLHF feels increasingly legacy outside frontier labs.
5. Evaluation Metrics
RLHF evaluation is multi-layered, given the multi-stage pipeline.
Reward Model Evaluation
Before PPO, you must verify your reward model is good:
Pairwise accuracy on held-out preferences: Most basic — does RM rank chosen above rejected? Should be 70-85% for good RM. Below 65% means RM didn't learn well.
Calibration: Are RM rewards proportional to human ratings? Plot RM score vs human Likert ratings. Linear correlation suggests good calibration.
Robustness: Test RM on adversarial inputs (typos, paraphrases, length variations). RM shouldn't be easily fooled.
Out-of-distribution behavior: Test RM on prompts/responses unlike training data. Rewards should still be reasonable (not collapse to extremes).
Reward score distribution: Histogram of rewards across diverse responses. Should show meaningful spread, not all bunched at one extreme.
PPO Training Metrics
Mean reward: Should rise. Track per iteration. Sudden plateau = stuck. Sudden drop = instability.
KL divergence (mean): Should grow controllably. Spike = drift. Common target: KL stays under 20-50.
Policy loss: Should be small (near zero), stable. Big swings indicate issues.
Value loss: Should decrease as value model improves. Plateau is fine; growth is bad.
Clip fraction: Percentage of tokens where PPO clipping was active. Should be moderate (10-30%). Very high means policy is changing too fast; very low means clipping isn't doing anything.
Entropy: Decreases over training (model becomes more deterministic). Should not collapse (drop to near zero).
Generation length: Watch for unbounded growth (length-based reward hacking).
Generation Quality (the real test)
Just like DPO, RLHF must be evaluated by generation quality, not training metrics alone.
Win rate vs SFT: Generate from SFT and PPO models on same prompts. Have GPT-4/Claude or humans pick preferred. Goal: 60-70%+ win rate vs SFT.
Win rate vs DPO: Critical comparison. If PPO underperforms DPO on your task, why use it?
Win rate vs frontier models: Compare to GPT-4 or Claude on same benchmarks.
Standardized benchmarks:
MT-Bench
AlpacaEval
Arena-Hard
IFEval
HumanEvalPack
Capability Regression (alignment tax)
RLHF can degrade general capabilities more than DPO. Critical to verify:
MMLU
GSM8K (math)
HumanEval (code)
TruthfulQA
HellaSwag
A few-point drop is expected ("alignment tax"). >5 point drops indicate over-training or reward hacking distortion.
Reward Hacking Detection
Specific to RLHF, you must check for hacking:
Length analysis: Has output length grown massively? Often a sign of length-based hacking.
Repetition rate: Are certain phrases appearing more than expected? "Magic words" that boost reward.
Diversity (distinct-n): Are outputs becoming homogeneous? Mode collapse or reward exploitation.
Calibration drift: Compare PPO outputs' rewards-to-quality ratio over training. If reward keeps growing but human-rated quality plateaus, RM is being exploited.
Adversarial probing: Manually try to elicit bizarre behavior. RLHF models often have hidden hacking patterns.
Domain-Specific Evaluation
Same as other techniques: build custom eval set matching production use case, get human or LLM-judge ratings, compare to baseline.
Production Metrics
User satisfaction
Task completion
Refusal rate (over-cautious is a common RLHF failure)
Drift over time
What to Highlight in Interviews
When asked about RLHF evaluation:
RM quality first: "Reward model achieved 79% pairwise accuracy on held-out preferences with reasonable calibration"


PPO training stability: "Mean reward grew steadily; KL stayed under 15; clip fraction averaged 18% — stable training"


Generation quality vs SFT: "65% win rate over SFT baseline judged by GPT-4 on 200 prompts"


Comparison to DPO: "PPO matched DPO performance on AlpacaEval (28.5 vs 28.1) but cost 4x more compute — not justified for our use case"


Reward hacking checks: "Output length grew 12% — within acceptable range; no anomalous repetition patterns"


Capability preservation: "MMLU dropped 2 points; GSM8K dropped 4 — within typical alignment tax"


The honest answer: "We ultimately switched to DPO because PPO's stability issues weren't worth the marginal quality difference for our scale."


The sophisticated answer to mention: "RLHF requires evaluating at three levels — reward model quality (pairwise accuracy, calibration), PPO training stability (reward growth without KL explosion), and final generation quality (win rate vs baseline). Reward hacking is the most insidious failure mode and requires explicit checks for length bias, repetition, and calibration drift between RM scores and actual human preferences."
This shows deep understanding of why RLHF is hard, not just how it works.

RLHF vs DPO — The Big Picture
Aspect
RLHF (PPO)
DPO
Stages
3 (SFT → RM → PPO)
1 (single training)
Models needed
4 (policy, ref, RM, value)
2 (policy, ref)
Stability
Notoriously unstable
Stable
Compute
4-5x DPO
Baseline
Quality ceiling
Slightly higher (frontier labs)
95-99% of RLHF
Hyperparameter complexity
Very high
Moderate
Online exploration
Yes (model generates own data)
No (fixed preference pairs)
Reward model
Trained separately
Implicit (no RM needed)
Modern usage
Frontier labs, specific cases
Default for most projects
When to use
Massive scale, frontier models, verifiable rewards
Almost everything else

The honest summary: For most projects in 2025, DPO is the right choice. RLHF is for frontier labs with the resources to manage its complexity and the data to extract its theoretical quality advantage.

That's RLHF/PPO end-to-end. This is the most complex technique in the list — read it twice, ask questions.
When you're ready, say "next" for Technique #7: GRPO — which is essentially "RLHF without the value model," used in modern reasoning models like DeepSeek-R1.

—--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------




Technique #7: GRPO (Group Relative Policy Optimization)
1. What is GRPO
The core concept: GRPO is a reinforcement learning algorithm that optimizes a language model using rewards, but without a value model. For each prompt, it samples a group of responses, computes rewards for all of them, normalizes those rewards within the group (subtracting the mean, dividing by std), and uses these normalized rewards directly as advantages for policy updates.
It's essentially PPO simplified for language models — same goal (optimize policy against reward), but skips the value model entirely.
The problem it solves:
PPO has two big practical issues:
The value model is expensive — same size as policy model, doubles your training memory
Value model training is unstable — it's trying to predict expected future reward at every token position, and getting this right is hard for sparse-reward tasks like reasoning
For tasks like math and code where rewards are sparse (you only know if the answer is correct at the end), the value model struggles. GRPO sidesteps this entirely by computing advantages from group statistics instead of value predictions.
The approach: "Why predict expected reward when I can just sample multiple responses and compare them to each other?"
Where it fits historically:
2017: PPO published (general RL)
2022: ChatGPT uses RLHF + PPO
2023: DPO replaces PPO for most alignment
2024 Jan: GRPO paper (DeepSeekMath)
2024 Dec: DeepSeek-R1 uses GRPO + verifiable rewards → state-of-the-art reasoning
2025: GRPO becomes dominant for reasoning models

GRPO became the breakout method of 2024-2025 because of DeepSeek-R1. R1 demonstrated that pure RL (without SFT) using GRPO with rule-based rewards could produce frontier-level reasoning. This shifted the field — suddenly everyone was training reasoning models with GRPO.
The intuition:
Imagine you're learning to solve math problems. You try a problem, get feedback (right/wrong). PPO would also need a "value model" predicting how good your current state is at every token of your solution. That's hard.
GRPO does this instead: solve the same problem 8 times. Now you have 8 attempts with 8 outcomes. The "advantage" of each attempt is just: how much better was this attempt than the average of the 8?
If you got 5 right and 3 wrong, the right ones get positive advantage, wrong ones get negative. Simple. No value model needed because the group itself provides the baseline.
Why this works specifically for reasoning:
For reasoning tasks, you have verifiable rewards — you can check if the final answer is correct. No reward model needed; just a rule-based check. Combined with GRPO's group-based advantage estimation, you get a clean RL pipeline:
Sample G solutions to a math problem
Check correctness of each (rule-based reward: 1 if correct, 0 if not)
Normalize within the group: correct ones get positive advantage, wrong ones negative
Update policy to favor patterns that led to correct answers
This is exactly what DeepSeek-R1 did, and it produced models that match or beat o1 on reasoning benchmarks.
Mental model:
PPO is like having a personal coach who watches your every move and tells you how good your position is. GRPO is like training with peers — you all try the same task, compare results, and learn from the difference between you. No coach needed.
2. How GRPO is Implemented
Stage 0: Prerequisites
GRPO can work in two modes:
Mode A: Start from SFT model (typical alignment use) Same as RLHF/DPO — refine an instruction-tuned model.
Mode B: Start from base model (DeepSeek-R1-Zero approach) Apply GRPO directly to a base model, using verifiable rewards. The model learns reasoning behavior from scratch through RL. This is groundbreaking — proves SFT might not be necessary for some capabilities.
Stage 1: Define the Reward Function
This is the most important design decision in GRPO.
Verifiable rewards (the GRPO sweet spot):
For tasks with checkable correctness, rewards are simple rule-based functions:
Math: Extract final answer, compare to ground truth → reward = 1 if correct, 0 if not
Code: Run generated code against test cases → reward = fraction of tests passed
Format: Check if output follows required structure → reward = 1 if matches
Length: Reward proximity to target length → continuous reward
Multi-choice QA: Match selected answer → binary reward
Composite rewards:
Often you combine multiple reward signals:
Correctness reward (does the answer match?): +1
Format reward (did it use the required <think> and <answer> tags?): +0.1
Length penalty (don't ramble): -0.001 × extra tokens
Language consistency (don't mix languages mid-response): +0.05
DeepSeek-R1 used this kind of composite: correctness + format + language consistency.
Learned rewards:
GRPO can also use a reward model (like RLHF) for tasks without verifiable answers. But the killer use case is verifiable rewards because then you don't need a separate RM training step.
Stage 2: Setup
You need only two models:
Policy model (π_θ): The model being trained. Updates each step.
Reference model (π_ref): Frozen copy of starting model. Used for KL penalty.
No value model. No reward model (for verifiable rewards). This is the major advantage over PPO.
Memory cost: 2x policy size (with LoRA, this is just one base + two adapter sets — minimal overhead).
Stage 3: The GRPO Training Loop
For each iteration:
A. Sample a batch of prompts.
Typically smaller than PPO batches (e.g., 8-32 prompts) because of step B's expansion.
B. Generate G responses per prompt (the "group").
For each prompt, generate G completions from the current policy with high temperature. Typical G: 4 to 64. DeepSeek-R1 used G=64.
If batch_size=8 and G=16, you're now generating 128 responses per iteration. This is the compute cost of GRPO — lots of generation per step.
C. Compute reward for each response.
For each of the G×batch_size responses, compute the reward (rule-based or learned). Now you have a reward for every response.
D. Compute group-relative advantages.
This is the GRPO core. For each prompt with its G responses:
For each response i in the group:
advantage_i = (reward_i - mean(rewards_in_group)) / std(rewards_in_group)

This normalization is the magic. Each response is compared to its peers, not to some absolute scale. Properties:
Advantages sum to zero within each group (mean is subtracted)
Best response in group has positive advantage; worst has negative
All tokens in a response share the same advantage (the response is treated as one decision)
This is much simpler than PPO's per-token GAE calculation.
E. Compute the policy loss.
For each token in each response:
ratio = π_new(token | context) / π_old(token | context)
obj1 = ratio × advantage
obj2 = clip(ratio, 1-ε, 1+ε) × advantage
loss = -min(obj1, obj2)

Same PPO-style clipping. The clipping prevents huge policy updates per step.
F. Add KL penalty.
Like PPO, GRPO uses a KL penalty to prevent drift from reference:
total_loss = policy_loss + β × KL(π_θ || π_ref)

Some implementations apply KL per-token; others as a global penalty. β is the KL coefficient — typical 0.001 to 0.04.
G. Backprop and update policy.
Standard gradient descent. Only policy parameters update. Reference stays frozen.
H. Repeat.
Continue for thousands of iterations. Sample new prompts (or reuse), generate fresh groups, score, update.
Stage 4: GRPO Hyperparameters
Fewer than PPO, but still important:
Group size (G): How many responses per prompt. Critical hyperparameter.
Small G (4-8): faster, less stable advantage estimates
Medium G (16-32): typical, good balance
Large G (64+): expensive but better signal — what DeepSeek-R1 used
Learning rate: Low. Typically 1e-6 to 5e-6.
KL coefficient (β): 0.001 to 0.04. Lower than PPO because group normalization provides natural stability.
Clip range (ε): 0.1-0.3, similar to PPO.
Generation parameters:
Temperature: high (0.9-1.0) to encourage diverse group samples
Top-p: 0.95
Max length: depends on task (8K-32K for reasoning)
Number of policy updates per group: Typically 1-4 epochs over the same group before generating new ones.
Stage 5: GRPO for Reasoning (DeepSeek-R1 approach)
The breakout application of GRPO. Specifics:
Composite reward design:
Correctness: did final answer match ground truth?
Format: did response include <think>...</think><answer>...</answer> structure?
Language consistency: did the model stay in one language?
Long generations:
Allow up to 32K tokens for reasoning chains
Model "thinks" extensively before answering
Group of 16-64 responses per prompt
Curriculum:
Start with simpler problems
Progress to harder ones
Mix domains (math, code, science, logic)
Two stages in R1:
R1-Zero: Pure GRPO from base model — no SFT. Discovered "aha moments" where model learns to reflect.
R1: SFT on R1-Zero outputs first, then GRPO. Cleaner outputs, better readability.
This produces models with extensive chain-of-thought, self-reflection, and verification — emergent from RL.
Stage 6: Monitoring GRPO Training
Reward (mean): Should rise. Track per iteration.
Reward distribution within groups: If all responses in a group get same reward (all correct or all wrong), advantages collapse to zero — no learning signal. Watch for "group collapse." Solution: harder/easier problems, more diversity.
KL divergence: Should grow controllably.
Generation length: Often grows during training as model learns longer reasoning. Famous in DeepSeek-R1: "aha moments" where length jumped suddenly.
Pass rate (accuracy on training problems): Should improve. The most direct measure of learning.
Format compliance: If using format rewards, track adherence over time.
Stage 7: GRPO Variants
DR.GRPO (Dr. GRPO): Removes some of GRPO's biases — particularly the length bias from advantage normalization. Used in some recent reasoning models.
Iterative GRPO: Run GRPO, generate new training data with improved model, possibly retrain reward (if learned) or refine reward function (if rule-based), continue.
REINFORCE++: Newer variant simplifying GRPO further with better baseline estimation.
RLOO (REINFORCE Leave-One-Out): Similar concept — uses leave-one-out estimation of baseline. Predates and influences GRPO.
Tools and Libraries
TRL's GRPOTrainer: Standard implementation, came in 2024
OpenRLHF: Supports GRPO at scale
veRL: ByteDance's framework, used for large-scale reasoning model training
Verl, OpenInstruct: Other implementations
Unsloth: Has GRPO support optimized for single-GPU training
3. Concrete Example for Google Colab
Goal: Train a small model to solve math word problems using GRPO with verifiable rewards.
This is GRPO's natural use case and very Colab-friendly.
The Setup
Model: Qwen2.5-1.5B-Instruct or Qwen2.5-Math-1.5B
Small enough for GRPO on Colab
Math-pretrained variants give faster convergence
Method: GRPO + LoRA
Dataset: GSM8K (math word problems)
~7,500 training problems
Each has problem statement + final numeric answer
Small enough to run experiments quickly
The Plan Step-by-Step
Step 1 — Environment: Install transformers, peft, trl (latest version with GRPOTrainer), accelerate, datasets, math-verify (for answer extraction). Mount Drive.
Step 2 — Load dataset:
Pull GSM8K from HuggingFace. Each example has:
question: word problem
answer: solution with explanation, ending with #### 42 (numeric answer after ####)
Extract just the final number for verification: parse "42" from "#### 42".
Step 3 — Define reward function:
Write a Python function reward_fn(prompt, completion, ground_truth):
1. Extract numeric answer from completion (regex for last number, or parse <answer> tags)
2. Compare to ground_truth
3. Return 1.0 if match, 0.0 if not

Optional second reward function for format:
1. Check if completion has <think>...</think><answer>...</answer> structure
2. Return 0.1 if yes, 0.0 if no

GRPOTrainer can take multiple reward functions and sums them.
Step 4 — Format prompts:
Wrap each problem in a prompt template:
Solve the following math problem step by step.
Show your reasoning inside <think>...</think> tags, then provide the final numeric answer inside <answer>...</answer> tags.

Problem: {question}

Step 5 — Configure LoRA:
r=16, alpha=32
target_modules = all linear layers
dropout=0.05
Step 6 — Configure GRPOTrainer:
learning_rate: 1e-6
per_device_batch_size: 4
gradient_accumulation_steps: 2
num_generations (G): 8 (8 responses per prompt — small for Colab)
max_prompt_length: 256
max_completion_length: 1024
temperature: 0.9
top_p: 0.95
beta: 0.04 (KL coefficient)
num_train_epochs: 1
bf16: True
gradient_checkpointing: True
logging_steps: 10
save_steps: 200
Step 7 — Train:
trainer = GRPOTrainer(
    model=model,
    reward_funcs=[correctness_reward, format_reward],
    train_dataset=dataset,
    args=training_args,
    ...
)
trainer.train()

What happens internally per step:
Sample 4 prompts
For each, generate 8 completions (32 total)
Score each with reward functions
Compute group-relative advantages (within each set of 8)
Compute PPO-style clipped loss with KL penalty
Update LoRA parameters
Time: ~3-6 hours on T4 for 1000 steps. Watch:
Mean reward: Should rise from ~0.1 (random) to ~0.4-0.6 over training
Format reward: Should saturate quickly (~0.1, all responses use format)
Mean completion length: Often grows — model learns to think more
KL divergence: Should stay small (<5)
Per-step accuracy: Track on a held-out set every 200 steps
Step 8 — Evaluate:
On GSM8K test set (1,319 problems):
Generate solution for each
Extract final answer
Compare to ground truth
Report accuracy
Compare:
Base Qwen2.5-1.5B-Instruct: ~50% accuracy on GSM8K
Your GRPO model: hopefully 60-65%+
A few percentage points improvement is significant for math.
Step 9 — Inspect outputs:
Look at sample completions. You should see:
Step-by-step reasoning inside <think> tags
Final answer in <answer> tags
Possibly self-correction ("Wait, let me recheck...")
Longer responses than base model
If you trained long enough, you might see the famous "aha moments" — sudden behavior changes where the model develops new strategies.
Step 10 — Save:
Save the LoRA adapter. ~150 MB. Combined with base, you have a math-specialist reasoning model.
What You'd Observe
Reward curve: Rises but noisily — RL is always noisy
Length growth: Completions become longer over training as model learns more elaborate reasoning
Group reward variance: Sometimes all 8 responses get same reward (collapse) — those steps don't contribute. Watch for this.
Sample evolution: Early outputs are short, often wrong. Later: longer, more methodical, with more correct answers.
Compute cost: Most expensive part is the 8x generation per prompt. Each training step is slow but quality of signal is high.
What Could Go Wrong
Group collapse: All 8 responses get same reward → no learning signal. Mitigations: use mixed difficulty problems, generate larger groups, ensure good temperature for diversity.
Reward hacking: Model finds patterns that score format reward without actually solving. Tighten reward function (e.g., require non-trivial reasoning length).
Mode collapse: All responses become identical. Increase temperature, decrease β, regenerate fresh groups more often.
Compute bottleneck: Generation takes 90% of training time. Use vLLM for faster generation if available, or shorter max_length.
Memory issues: Group generation creates many sequences in memory. Reduce G or batch size.
No improvement: Reward function might be too strict (always 0) or too loose (always 1). Calibrate so 30-70% of attempts succeed initially.
4. Pros and Cons
Pros
No value model needed. Major memory savings vs PPO. Crucial for large models or constrained hardware.
No reward model needed for verifiable tasks. Math, code, format — just write a Python function. Massive simplification.
More stable than PPO. Group normalization provides natural baseline; less hyperparameter sensitivity.
Effective for reasoning. Proven by DeepSeek-R1 — produces frontier-level reasoning models.
Scalable to large models. With LoRA + verifiable rewards, you can train 70B+ reasoning models on modest hardware.
Discovers emergent behavior. Models can learn self-reflection, verification, multi-strategy approaches — none explicitly trained for.
Compatible with PEFT. GRPO + LoRA is the standard production setup.
Works with composite rewards. Easy to combine correctness + format + safety + style rewards.
Can train from base model. R1-Zero showed pure RL on a base model works — no SFT needed for reasoning.
Group-relative is interpretable. "This response was better than its peers" is easy to reason about vs PPO's value predictions.
Modern, actively researched. Cutting-edge — many improvements (Dr. GRPO, REINFORCE++) are recent.
Cons
Compute-heavy generation. G responses per prompt means G× generation cost. For G=64, that's 64x the inference cost per training step.
Sparse rewards for hard problems. If problems are too hard, all G responses fail → zero advantage → no learning. Need careful curriculum.
Group collapse risk. All same reward = no signal. Common failure mode.
Best for verifiable tasks. Tasks without checkable answers (creative writing, open-ended chat) are awkward — you're back to needing a reward model.
Long training times. RL is slow. Many iterations needed for visible improvement. Days to weeks for large models.
Generation infrastructure matters. Slow generation = slow training. vLLM or similar is almost mandatory for serious GRPO.
Reward function design is critical. Bad reward = wasted compute. Reward hacking is real (e.g., model gaming format checks).
Length bias. Group normalization can favor longer responses if they're correlated with success. Recent variants (Dr. GRPO) address this.
Newer, less battle-tested than PPO. Fewer best practices, more papers in flux. Tooling still maturing.
Hyperparameter G is sensitive. Wrong group size badly hurts performance.
Catastrophic forgetting. Like all RL methods, can lose general capabilities while specializing.
Inference-time exploration limits. Unlike DPO which has all data upfront, GRPO discovers as it goes — slow on hard problems where exploration takes time.
5. Evaluation Metrics
Training-Time Metrics
Mean reward: The primary signal. Should rise. Track per iteration.
Reward variance within groups: Healthy GRPO has variance — some succeed, some fail, learning happens. If variance is zero (all same reward), no learning that step.
Per-task reward breakdown: If using composite rewards, track each separately. Are correctness and format rewards both rising? If only format is rising while correctness stagnates, you have a problem.
KL divergence from reference: Should grow controllably. Sudden spikes indicate instability.
Policy loss: Should be small and stable.
Mean completion length: Often grows. Track to detect length-bias hacking or healthy reasoning expansion.
Clip fraction: Percentage of tokens where PPO clipping was active.
Effective group size: How many groups had non-zero variance (i.e., contributed to learning). Low effective group size = curriculum problem.
Generation Quality
The real test for GRPO models is task-specific accuracy.
For math:
GSM8K accuracy: Standard benchmark, ~50% baseline for small models
MATH benchmark: Harder competition-style problems
AIME problems: Challenging math competition
Pass@1, Pass@k: Single-attempt vs k-attempt accuracy
For code:
HumanEval: Standard code benchmark
MBPP: More problems
LiveCodeBench: Recent, less contaminated
Pass@1 with execution: Does generated code pass test cases?
For reasoning:
MMLU-Pro: Harder MMLU variant
GPQA: Graduate-level science questions
ARC-Challenge: Reasoning benchmark
BBH (BIG-Bench Hard): Complex reasoning tasks
For general chat:
MT-Bench, AlpacaEval (if using GRPO for general alignment with learned reward)
GRPO-Specific Diagnostics
Reasoning length distribution: Histogram of response lengths. Look for:
Healthy growth over training (model thinks more)
Bimodal distribution (some short, some long) — possibly mode collapse
Massive growth (>10K tokens average) — possible reward hacking via length
Reflection/verification frequency: Count phrases like "wait", "let me check", "actually" in outputs. Indicates emergent self-correction.
Format compliance rate: Percentage of outputs following the <think> and <answer> structure if you trained for it.
Group reward statistics:
Mean reward across groups
Variance within groups (need >0 for learning)
Group success rate distribution
Reward hacking indicators:
Repetitive phrases boosting reward
Excessive length gaming length-related rewards
Format compliance without actual reasoning
Capability Regression
GRPO can hurt general capabilities while specializing:
MMLU drop after math GRPO?
General chat quality drop?
Writing quality drop?
A few-point drop is acceptable; large drops mean over-specialization.
Comparison Metrics
Compare against:
Base model (no fine-tuning) — baseline
SFT-only model (instruction-tuned, no RL) — common alternative
DPO model on same task (if applicable)
Reference frontier model (o1, R1, GPT-4) on same benchmarks
A successful GRPO run beats SFT on the target task by meaningful margins.
Custom Domain Evaluation
For real GRPO projects, build a custom test set matching production:
500-1000 representative problems
Ground truth answers
Scoring function (rule-based or human-verified)
Run base, SFT, GRPO, and report comparative accuracy
Production Metrics
Inference latency: GRPO models often generate longer (more reasoning). Latency increases proportionally. Mitigations: smaller max_tokens, distillation to non-reasoning model.
Success rate on real user queries: Track in production
Hallucination rate: Reasoning models can be more confident in wrong answers — monitor
Compute cost per query: Long reasoning = expensive. Cost-benefit analysis.
What to Highlight in Interviews
When asked about GRPO evaluation:
Training stability: "Mean reward grew from 0.12 to 0.51 over 2K steps; KL stayed under 3"


Group diversity: "Average reward variance within groups was 0.18 — healthy learning signal across iterations"


Task accuracy: "GSM8K accuracy: base 51%, SFT 56%, GRPO 68% — meaningful improvement from RL"


Comparison to alternatives: "GRPO beat DPO by 8 points on GSM8K because verifiable rewards capture correctness directly, where DPO's preference pairs were noisier signal"


Emergent behavior: "Average reasoning length grew from 180 to 720 tokens; manual review showed self-correction in 31% of outputs vs 4% in base"


Reward hacking checks: "Length growth was paired with accuracy growth — not pure length gaming. Format compliance reached 98% without sacrificing reasoning depth"


Capability preservation: "MMLU dropped 1.5 points; HumanEval improved 4 points — net positive across general tasks"


The sophisticated answer: "GRPO's evaluation hinges on the interaction between reward design, group statistics, and emergent behavior. You're not just measuring 'did accuracy improve' — you're checking that improvement came from genuine reasoning gain, not reward hacking, and that group rewards had healthy variance throughout training. Reasoning length and self-reflection frequency are good emergent metrics; sudden behavior shifts ('aha moments') indicate the model is discovering new strategies."
This shows you understand GRPO isn't just "PPO without the value model" — it's an algorithm whose effectiveness depends on careful coordination of group sampling, reward design, and curriculum.

GRPO vs PPO vs DPO — The Big Picture
Aspect
DPO
PPO (RLHF)
GRPO
Models in memory
2
4
2
Reward model needed
No (implicit)
Yes (learned)
No (rule-based for verifiable tasks)
Value model needed
No
Yes
No
Online generation
No
Yes
Yes
Best for
General alignment
Frontier alignment
Reasoning / verifiable tasks
Compute cost
Low
High
Medium-high (G× generation)
Stability
High
Low
Medium-high
Data needed
Preference pairs
Preferences (for RM)
Ground truth (for verification)
Famous use
Most open-source LLMs
ChatGPT, Llama 2
DeepSeek-R1, reasoning models
Year of dominance
2024
2022-2023
2024-2025

The honest summary:
General alignment / chat quality → DPO. Simple, effective, cheap.
Frontier-scale alignment with massive resources → PPO. Established, powerful when done right.
Reasoning, math, code, anything verifiable → GRPO. Modern standard, no reward model needed.
GRPO's killer feature is that for tasks with rule-based correctness, the entire RLHF complexity collapses: no preference data, no reward model, just a Python function checking if the answer is right.

That's GRPO end-to-end. This is the most modern technique on our list — actively evolving in 2025.
When you're ready, say "next" for our final technique, #8: Distillation — a completely different topic (model compression, not alignment), but critical for production deployment economics.



—----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------




DPO vs RLHF (PPO) vs GRPO — Complete Comparison
The One-Line Definitions
DPO: Single-stage supervised training on preference pairs — no RL, no reward model, no online generation
RLHF (PPO): Three-stage RL pipeline with a learned reward model and value model
GRPO: RL with online generation but no value model — uses group statistics for advantages
Conceptual Foundation
What They All Share
All three are alignment techniques that come after SFT. They refine an instruction-tuned model based on signals about response quality — preferences (DPO, RLHF) or rewards (GRPO, RLHF).
All three need:
A starting SFT model (the policy)
A frozen reference model (for KL anchoring)
Some signal about response quality
All three optimize the same theoretical objective: maximize expected quality of responses while staying close to the reference model (KL-constrained reward maximization).
Where They Diverge
The key difference is how they get the quality signal and how they apply it:
DPO: "Here are pairs of (better, worse) responses. Adjust the model to prefer the better ones."
RLHF: "I'll train a separate model to score responses, then use RL to maximize that score."
GRPO: "I'll generate multiple responses to each prompt, score them with a function, and learn from the relative differences within each group."
Stage-by-Stage Comparison
Pre-requisite: SFT Model
All three need this. No differences.
Data Required
Aspect
DPO
RLHF (PPO)
GRPO
What you need
(prompt, chosen, rejected) triples
(prompt, chosen, rejected) triples for RM training, then prompts only for PPO
Prompts + ground truth (or reward function)
Format
Static preference pairs
Static preferences for stage 2; live generation for stage 3
Prompts only; rewards computed live
Typical size
5K-50K pairs
50K-500K preference pairs + millions of prompts for PPO
10K-100K prompts with verifiable answers
Data source
Human or AI annotators
Human annotators (gold standard)
Existing labeled datasets (math, code)
Cost
Medium (collect pairs once)
High (collect pairs + need many prompts)
Low (often use public datasets like GSM8K)

Models in Memory During Training
Component
DPO
RLHF (PPO)
GRPO
Policy (trainable)
✓
✓
✓
Reference (frozen)
✓
✓
✓
Reward model (frozen)
✗
✓
✗ (for verifiable tasks)
Value model (trainable)
✗
✓
✗
Total models
2
4
2

Memory implication for 7B model in BF16:
DPO: ~28 GB base (with LoRA, much less because policy and reference share base)
RLHF: ~80-100+ GB (4 models, 2 with optimizer states)
GRPO: ~28 GB base + extra for group generation
Training Mechanics
DPO:
Sample batch of preference triples
Compute log-probs for chosen and rejected under both policy and reference (4 forward passes)
Compute log-sigmoid loss based on log-prob differences
Backprop through policy
Standard supervised learning loop — no generation, no rollouts
RLHF (PPO):
Sample batch of prompts
Generate responses from current policy (rollout phase) — slow!
Score responses with reward model
Compute KL penalty against reference
Run value model on each token to predict expected future reward
Compute GAE advantages using value predictions
PPO clipped objective updates policy
Update value model with MSE loss
Multiple epochs over the rollout before generating new ones
GRPO:
Sample batch of prompts
For each prompt, generate G responses (e.g., 16) with high temperature
Score each response with reward function (rule-based or learned)
Compute group-relative advantages: (reward - group_mean) / group_std
PPO-style clipped objective with these advantages
KL penalty against reference
Backprop through policy
Loss Functions
DPO loss (for one preference pair):
L_DPO = -log σ(β × [(log π(chosen) - log π_ref(chosen)) - (log π(rejected) - log π_ref(rejected))])

It's a single closed-form classification loss. Pushes chosen log-prob up relative to rejected, anchored by reference.
RLHF loss (for one rollout):
L_PPO = -E[ min(ratio × A, clip(ratio, 1-ε, 1+ε) × A) ] + β × KL(π || π_ref)

Where:
ratio = π_new(token) / π_old(token)
A = advantage from value model and GAE
Plus separate value model loss: MSE between predicted and actual returns
Multiple terms, multiple models, multiple updates.
GRPO loss (for one prompt with group of G responses):
L_GRPO = -E[ min(ratio × A_group, clip(ratio, 1-ε, 1+ε) × A_group) ] + β × KL(π || π_ref)

Same PPO-style structure but A_group comes from group normalization, not value model:
A_group_i = (reward_i - mean(group_rewards)) / std(group_rewards)

Online vs Offline
This is a fundamental distinction:
DPO is offline: All data is pre-collected. The model learns from a fixed dataset of preferences. No new generation during training. Like traditional supervised learning.
RLHF and GRPO are online: The model generates its own training data during training. Each iteration produces fresh rollouts. Like real RL — exploration matters.
Implications:
Exploration: Online methods can discover new behaviors not in pre-existing data. Offline methods can't go beyond what's in their pairs.
Compute: Online methods are much more expensive — generation dominates training time.
Stability: Offline methods are more stable (fixed data); online methods have a moving distribution.
Data efficiency: Offline methods often need fewer total samples but those samples must be carefully curated.
When Each Excels
DPO Wins When:
You already have preference pairs (or can generate them cheaply)
Compute is constrained — single GPU, modest budget
The desired behavior can be expressed through pairwise comparisons
You want stability and predictability
General chat quality, helpfulness, harmlessness, style alignment
You need fast iteration cycles
Your team doesn't have RL expertise
Real examples: Most open-source chat models from late 2023 onward — Zephyr, Tulu, OpenChat, many Llama 3 fine-tunes.
RLHF (PPO) Wins When:
You're a frontier lab with massive resources
You have huge preference datasets (hundreds of thousands+)
You can afford 4-5x compute vs alternatives
You have strong RL expertise
You want maximum quality ceiling regardless of cost
You're doing iterative rounds of preference collection and refinement
The reward model can be reused across many training runs and inference-time methods (best-of-N sampling, rejection sampling)
Real examples: ChatGPT, GPT-4, Claude, Llama 2 (used 5 iterations of RLHF), early Anthropic models.
GRPO Wins When:
You're training reasoning models (math, code, science)
You have verifiable rewards (rule-based correctness checks)
You want to skip the reward model entirely
You need RL exploration but don't want PPO's complexity
Pass-rate matters more than preference matching
You're working with chain-of-thought or long reasoning chains
Real examples: DeepSeek-R1 and R1-Zero, Kimi-K1.5, many open reasoning models in 2025, math-specialist models.
Stability and Failure Modes
DPO Failure Modes
Likelihood collapse: Both chosen and rejected probabilities drop toward zero. The model becomes uncertain about everything. SimPO, IPO, DPOP variants address this.
Length bias: If chosen responses are systematically longer, model learns "longer = better." Common.
Overconfidence: Model becomes too peaked, loses calibration.
Limited expressiveness: Can only learn from pairs, not from rich reward signals.
Stability: High. Standard supervised learning. Rarely catastrophic.
RLHF (PPO) Failure Modes
Reward hacking: Policy finds RM exploits — repetitive phrases, length gaming, format tricks. Insidious because rewards keep rising while quality drops.
KL explosion: Policy drifts too far from reference, becomes incoherent.
Mode collapse: Policy becomes deterministic, generates same response for diverse prompts.
Value model instability: Value model fails to learn, hurting advantage estimates.
Catastrophic forgetting: General capabilities decline.
Stability: Notoriously low. Often quoted: "RLHF is mostly just praying." Multiple restarts are common.
GRPO Failure Modes
Group collapse: All G responses get same reward → zero variance → no learning. Common with very easy or very hard problems.
Reward hacking: Especially with composite rewards — model gives format compliance without real reasoning.
Length bias: Group normalization can favor longer responses. Dr. GRPO addresses this.
Generation cost dominates: Most compute goes to generating the group. Slow training.
Sparse signal on hard problems: If pass rate is near 0%, no positive signal. Need curriculum.
Stability: Medium-high. More stable than PPO due to simpler architecture; less stable than DPO due to online generation.
Computational Cost Breakdown
For training a 7B model with similar quality target:
DPO:
~24 hours on 1× A100
2 forward passes per example (policy + reference)
No generation during training
Memory: ~30 GB peak with LoRA
Cost: $50-200 for full training
RLHF (PPO):
~5-10 days on 8× A100
Reward model training: separate ~12 hours
PPO: generation + 4 forward passes per token + 2 backward passes
Memory: 100+ GB
Cost: $5,000-20,000 for full pipeline
GRPO:
~3-5 days on 4× A100
Generation dominates: G forward passes per prompt for rollout
2 forward passes per token for loss
Memory: ~50 GB peak with LoRA
Cost: $1,000-5,000
The compute gap is massive — RLHF is roughly 50-100x more expensive than DPO for similar end quality on standard alignment.
Quality Comparison
This is where the picture gets interesting.
On General Chat Quality
Multiple papers and practitioners report:
DPO ≈ PPO on AlpacaEval, MT-Bench, Arena-Hard
DPO sometimes slightly better, sometimes slightly worse
Differences are within noise for most tasks
Conclusion: For chat alignment, DPO matches PPO at fraction of cost
On Reasoning Tasks (math, code, science)
GRPO dominates — proven by DeepSeek-R1 outperforming RLHF approaches on math
DPO can do reasoning but is limited to pre-existing preference distribution
PPO can match GRPO but with much more complexity
Conclusion: GRPO is the standard for reasoning in 2025
On Frontier-Scale Alignment
PPO has slight edge at the absolute frontier with massive data and compute
The gap shows up on subtle dimensions (tone, helpfulness, harmlessness balance)
But cost-effectiveness matters — most labs can't afford PPO scale
Conclusion: PPO ceiling is highest, but DPO/GRPO are 95%+ at fraction of cost
Hyperparameter Sensitivity
Hyperparameter
DPO
RLHF
GRPO
Learning rate
Critical (5e-7 to 5e-6)
Critical (very low: 1e-6)
Critical (1e-6 to 5e-6)
β (KL coefficient)
Critical (0.1-0.3)
Critical (0.01-0.2, often dynamic)
Important (0.001-0.04)
Group size G
N/A
N/A
Critical (8-64)
Clip range ε
N/A
Important (0.1-0.3)
Important (0.1-0.3)
Reward model
N/A
Critical (separate training)
N/A for verifiable rewards
Total tunable HPs
~5
~15-20
~8-10

DPO is the most forgiving. RLHF has the most knobs and they all matter. GRPO is in between.
Data Efficiency
How much data does each need to reach equivalent quality?
DPO: 5K-20K well-curated preference pairs can produce strong alignment. Quality > quantity.
RLHF: Reward model needs 50K+ preferences for robustness; PPO benefits from millions of prompts during training (cheap because no labels needed for prompts).
GRPO: Surprisingly data-efficient because each prompt is reused (generates G responses). 10K verifiable problems can drive significant improvement.
For preference data specifically:
DPO scales well with quality
RLHF scales well with quantity
GRPO often doesn't need preferences at all
Iteration Speed
How fast can you experiment?
DPO: Fastest. Train, evaluate, adjust hyperparameters, repeat in hours. The whole cycle is supervised learning.
RLHF: Slowest. Each experiment is days. Reward model retraining adds another stage. Hard to do hyperparameter sweeps.
GRPO: Medium. Online generation slows things down vs DPO, but no reward model training stage. Days per experiment.
Reusability and Modularity
DPO outputs: Just a fine-tuned model. Adapter or full weights. Use as is.
RLHF outputs: Fine-tuned model + reusable reward model. RM can be used for:
Best-of-N sampling at inference
Rejection sampling fine-tuning
Future RLHF runs
Quality scoring in production
GRPO outputs: Just a fine-tuned model. Reward function (Python code) is trivially portable.
The reward model is one of RLHF's underappreciated benefits — it's a reusable artifact that pays dividends beyond the original training.
Exploration Capability
DPO: None. Limited to learning from existing preference pairs. Can only refine in directions the data points to.
RLHF: Yes. Policy generates novel responses, reward model scores them, policy learns from this exploration. Can discover behaviors not in pre-existing data.
GRPO: Yes. Same exploration mechanism — policy generates groups, learns from outcomes. With verifiable rewards, exploration is grounded in actual correctness.
This is why RLHF and GRPO can sometimes exceed pure SFT-derivable behavior, while DPO is fundamentally bounded by its pair distribution.
Catastrophic Forgetting Risk
DPO: Low. Closer to supervised learning, more stable updates.
RLHF: High. RL can drive policy far from initialization. KL penalty helps but isn't perfect.
GRPO: Medium. KL penalty + group normalization provide stability, but online RL still has drift risk.
Compatibility with PEFT (LoRA)
All three work with LoRA, with different memory benefits:
DPO + LoRA: Policy and reference share base model. Just two adapter sets. Massive memory savings.
RLHF + LoRA: Policy gets LoRA, reference shares base. Reward and value models can also be LoRA-adapted (or frozen). Still expensive but tractable.
GRPO + LoRA: Like DPO, policy and reference share base with different adapters. Generation cost is the bottleneck, not parameter count.
Real-World Adoption Trends
Pre-2023: RLHF dominant. PPO was the only game in town for alignment.
Late 2023: DPO paper releases. Open-source community migrates rapidly. Llama 2 was last major model trained with PPO.
2024: DPO is standard for chat/general alignment. Most open models use DPO or variants (SimPO, ORPO).
Late 2024-2025: GRPO emerges with DeepSeek-R1. Reasoning models become a major category. GRPO becomes standard for verifiable-reward tasks.
2025 status quo:
Chat/general alignment → DPO (or SimPO/ORPO variants)
Reasoning/math/code → GRPO
Frontier labs with massive resources → still some PPO, increasingly hybrid
Many models use combinations: SFT → DPO → GRPO
Summary Decision Framework
Use DPO when: You're doing general chat alignment, have preference data, need to iterate fast, work with constrained compute, want simplicity and stability.
Use RLHF (PPO) when: You're at frontier scale, have massive preference data, need maximum quality, want a reusable reward model, can afford the complexity and compute.
Use GRPO when: You're training reasoning models, have verifiable rewards (math, code, format), want RL exploration without reward model overhead, need to scale to long generations.
The honest summary in one paragraph:
DPO replaced RLHF as the default alignment method because it achieves 95%+ of the quality at 1/50 the cost and 1/10 the complexity. RLHF survives at frontier labs and for use cases where the reusable reward model adds value. GRPO emerged as a third path specifically for reasoning tasks, where verifiable rewards eliminate the need for both the reward model and DPO's preference data. In 2025, a typical training pipeline might be: SFT → DPO for chat quality → GRPO for reasoning capability — using the right tool for each kind of improvement.
The Quick-Reference Table
Aspect
DPO
RLHF (PPO)
GRPO
Training stages
1
3
1
Models in memory
2
4
2
Reward model needed
No
Yes
No (verifiable)
Value model needed
No
Yes
No
Data type
Preference pairs
Preferences + prompts
Prompts + ground truth
Online generation
No
Yes
Yes
RL or supervised
Supervised
RL
RL
Stability
High
Low
Medium-high
Compute cost
1x
50-100x
10-30x
Hyperparameter sensitivity
Low
Very high
Medium
Best for
General alignment
Frontier alignment
Reasoning
Implementation complexity
Low
High
Medium
Production maturity
High
Highest
Medium-high
Quality ceiling
High
Highest
High (specialized)
2025 dominance
Most open-source chat
Frontier labs
Reasoning models


For interviews, the key narrative is: "DPO and GRPO are both responses to RLHF's complexity, but they took different paths. DPO eliminated RL entirely by mathematically deriving how to optimize the same objective from preferences directly. GRPO kept RL but eliminated the value model by using group statistics. RLHF remains the most powerful but is overkill for most projects — its ceiling is highest, but DPO and GRPO together cover most production alignment needs at a fraction of the cost."
That's the complete picture. Want me to go even deeper on any specific aspect — like the mathematical derivation of why DPO is equivalent to PPO under certain assumptions, or the exact reward design in DeepSeek-R1's GRPO setup, or how iterative DPO compares to iterative RLHF?


—----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Technique #8: Knowledge Distillation
1. What is Distillation
The core concept: Distillation is the process of training a smaller "student" model to mimic a larger "teacher" model. The student learns from the teacher's outputs (predictions, probabilities, or intermediate representations) rather than just raw labels. The goal: get most of the teacher's quality in a fraction of the size.
The problem it solves:
Large models are expensive to serve. GPT-4-class models cost dollars per million tokens. Running a 70B model needs multiple GPUs and gives high latency. But in production, you often need:
Fast responses (low latency)
Cheap inference (millions of requests)
Edge deployment (phones, browsers, IoT)
Specialized capability without paying for general-purpose intelligence
Distillation is how you take an expensive frontier model's quality and compress it into a tiny deployable model. It's the production-economics technique.
Where it fits in the ML landscape:
Unlike SFT/LoRA/DPO/GRPO which are about training a model, distillation is about compressing a model. The output is a different (smaller) model with similar behavior.
Pre-trained Teacher Model (70B, expensive)
            ↓
    Distillation Process
            ↓
Small Student Model (7B, cheap, fast)

The student inherits the teacher's specialized abilities but at deployable cost.
Why distillation isn't just "train a small model on the same data":
If you trained a 7B model from scratch on the same data, you'd get a 7B-quality model. Distillation lets the 7B model learn from the teacher's outputs — which contain way more information than raw labels.
Why? Because the teacher's probability distribution over outputs reveals what it "thinks" — not just the correct answer but how confident, what alternatives it considered, what patterns it sees. Training the student on this distribution transfers the teacher's reasoning patterns, not just its answers.
The famous example from Hinton's original paper: a teacher classifying "cat" might output:
cat: 0.92
dog: 0.05
fox: 0.02
car: 0.001
The student training on "cat: 1.0, all others: 0.0" learns less than training on the full distribution. The teacher is "leaking" knowledge that cats are similar to dogs and foxes, dissimilar to cars. This is the dark knowledge in soft probabilities.
Real-world examples:
GPT-4o-mini, GPT-4.1-mini, GPT-4.1-nano: Distilled from larger OpenAI models
Claude Haiku: Distilled from larger Claude models
Gemini Flash: Distilled from Gemini Pro/Ultra
DistilBERT, DistilGPT-2, TinyLlama: Famous open-source distillations
Phi family (Microsoft): Heavily distilled and synthetic-data-trained small models
DeepSeek-R1-Distill series: Distillations of R1 into Qwen and Llama bases — making reasoning capability accessible at small scale
The intuition:
Imagine a master chess player teaching a student. Just showing the student the best move (label) is weak training. Better: explain why this move, why not those alternatives, what dangers exist, what strategic principles apply. The teacher's "thinking" — encoded in their probability distribution over moves — is what makes them strong. Distillation transfers this thinking.
Mental model:
Pre-training is like sending someone to college on their own. Distillation is like apprenticing them to a master — they learn faster and better because they're guided by someone who already has expertise. The student model "skips" some of the discovery process by absorbing the teacher's distilled knowledge.
2. How Distillation is Implemented
Stage 1: Choose Teacher and Student
Teacher selection:
Must be significantly better than student at the target task
Common: 70B teacher → 7B student; GPT-4 → 7B/13B student
Teacher should be reliable for your domain — its mistakes become student's mistakes
Often a frontier model (GPT-4, Claude, Gemini Pro) or a specialized large model (R1, o1)
Student selection:
Architecture often similar to teacher (same model family) but can differ
Size determined by deployment constraints: latency, memory, cost
Common sizes: 1B-7B for "small but useful"; <1B for "edge deployment"
Pre-trained student gives faster convergence than random init
Compatible vs incompatible architectures:
Same family (Llama-70B → Llama-7B): Easy, embeddings and tokenizer align, full distillation methods available
Same tokenizer, different architecture (Llama → Mistral): Most methods still work
Different tokenizer entirely (GPT-4 → Llama): Limited to response-based distillation (the most flexible kind)
Stage 2: Choose Distillation Method
There are several fundamentally different approaches. Important to understand the spectrum:
A. Response-Based Distillation (Black-Box Distillation)
What you do: Use teacher to generate responses to prompts, train student on these (prompt, teacher_response) pairs as regular SFT.
When you use it: When you only have API access to the teacher (no probabilities) — e.g., distilling from GPT-4 via API.
How it works:
Curate or generate prompts covering target capabilities
Send each prompt to teacher, collect response
Train student via SFT on (prompt, response) pairs
The student learns to imitate the teacher's outputs
Most common distillation method in 2024-2025 because it works with any teacher (including closed-source APIs).
This is what produces models like Alpaca (distilled from GPT-3.5 via API), Vicuna, WizardLM, OpenHermes, and most synthetic-data models.
B. Logit-Based Distillation (White-Box Distillation)
What you do: Use teacher to produce full probability distributions over the vocabulary at each token position. Train student to match these distributions.
When you use it: When you have full access to teacher's logits (open-source teacher, or your own model).
How it works:
For each (prompt, response) pair, run both teacher and student
Get teacher's logits over the vocabulary at each token position
Compute teacher's probability distribution (softmax with temperature)
Train student to match this distribution using KL divergence loss
The "temperature" parameter softens the distribution:
Temperature = 1: standard softmax
Temperature = 4-10: softer distribution, more information transferred
Higher temperature reveals more "dark knowledge"
This is the original Hinton-style distillation. Higher quality than response-based but requires teacher logits.
C. Hidden State / Feature Distillation
What you do: Train student to match teacher's intermediate layer activations, not just outputs.
When you use it: For very deep transfer of teacher's representations.
How it works:
Pick corresponding layers in teacher and student (e.g., middle layers)
Train student so its hidden states at those layers match teacher's
Add MSE loss between teacher's and student's intermediate representations
Often combined with logit distillation
This was big for DistilBERT (which matched BERT's hidden states). Less common for modern LLMs because layer counts and dimensions differ too much.
D. Step-by-Step Distillation (Rationale Distillation)
What you do: Teacher generates not just answers but reasoning chains; student learns to produce both.
When you use it: For reasoning distillation. This is how DeepSeek-R1's reasoning was distilled into smaller models.
How it works:
Teacher generates response with full chain-of-thought
Student trains on (prompt, reasoning_trace, answer) triples
Student learns to think like the teacher, not just answer
Critical for reasoning models — without the chain-of-thought, small students can't replicate large model reasoning.
E. On-Policy Distillation
What you do: Student generates a response; teacher provides feedback (probability distribution or reward); student updates based on this.
When you use it: When you want the student to actively explore and learn from corrections.
How it works:
Student generates response to a prompt
Teacher evaluates this response (provides probabilities or scores)
Student updates based on the difference
Similar to RL but with teacher providing the signal instead of a reward function.
Stage 3: Data Preparation
For response-based distillation (most common):
Data sources:
Public prompt datasets (Alpaca-style instructions)
Synthetic prompt generation (use teacher to generate diverse prompts)
Domain-specific prompts for specialized distillation
User logs from production (with consent and privacy)
For each prompt:
Generate response from teacher
Optionally generate multiple responses, keep best (filtering)
Save as (prompt, response) pair
Key considerations:
Diversity: Cover wide range of tasks if doing general distillation; narrow if specialized
Quality filtering: Discard teacher responses that fail (errors, hallucinations, weird format)
Scale: Typically 10K-1M+ examples for general distillation; smaller for specialized
Coverage: Make sure data covers the capabilities you want in the student
For logit-based distillation:
You need both prompts and teacher logits. Either:
Pre-compute logits for fixed responses (memory-heavy)
Compute logits on the fly during training (compute-heavy)
Most implementations compute logits during training because storing full vocabulary distributions for millions of tokens is prohibitive.
Stage 4: Training Setup
For response-based distillation:
Identical to SFT. Same data format, same loss (cross-entropy on response tokens), same tooling. The only difference is where the data came from — it came from a teacher model.
Standard config:
Standard SFT trainer (TRL's SFTTrainer)
Learning rate, batch size, schedule — all same as SFT
LoRA or full FT depending on resources
1-3 epochs
For logit-based distillation:
You need a custom training loop or specialized library that:
Runs forward pass on student
Runs forward pass on teacher (with torch.no_grad())
Computes both:
Hard loss: cross-entropy of student vs. true labels (with weight α)
Soft loss: KL divergence between student and teacher distributions, with temperature T (with weight 1-α)
Combined loss: total = α × hard_loss + (1-α) × T² × soft_loss
Backprop through student only
The T² scaling factor preserves gradient magnitudes when temperature softens the distribution.
Typical hyperparameters:
Temperature T: 2-10
Alpha (hard/soft balance): 0.1-0.5 (mostly soft)
Learning rate: similar to regular fine-tuning
Stage 5: Different Distillation Strategies
Single-stage distillation: Train student directly on teacher outputs. Most common.
Multi-stage distillation:
Distill 70B → 13B
Then 13B → 7B
Then 7B → 1B Each step minimizes capability loss. Slower but better quality at smallest sizes.
Distillation with continued pre-training: Start with teacher-generated synthetic text (not just instructions). Continue pre-training the student on this. Then SFT.
Capability-specific distillation: Don't distill general knowledge — only specific capabilities. For example, distill only the reasoning ability of R1 by training on its reasoning traces.
Distillation + RL: Distill first (cheap way to get baseline ability), then apply GRPO/DPO on top to refine. DeepSeek-R1-Distill models use this.
Self-distillation: Use a model to distill itself, often with curriculum (model teaches future versions of itself). Useful for iterative quality improvement.
Cross-architecture distillation: Teacher is Transformer, student is Mamba or another architecture. Response-based only because internal representations differ.
Stage 6: Filtering and Curation
A critical step often underappreciated:
Filter teacher outputs by quality:
Reject outputs that fail format checks
Reject outputs the teacher itself rates as low-quality
For verifiable tasks: reject incorrect answers
For code: reject non-executing code
For factual: reject hallucinated outputs (if detectable)
Reject-sample with multiple generations:
Generate N responses per prompt from teacher
Pick the best (highest teacher confidence, passes tests, etc.)
Train student on the curated best
This dramatically improves distillation quality. The student inherits the best of the teacher, not the average.
Stage 7: Evaluation Loop
Train student. Evaluate on benchmarks. Compare to:
Teacher (upper bound)
Same-size model trained from scratch on same data (baseline)
Same-size model trained on public instruction data (alternative baseline)
Gap to teacher tells you how much capability was preserved. Gap to baseline tells you how much distillation added.
Tools and Libraries
HuggingFace TRL: Has DistillationTrainer for some methods
DistilKit (by Arcee.ai): Specialized distillation toolkit
TextBrewer: Earlier-era distillation library
MiniLLM: Reverse-KL distillation implementation
Standard SFTTrainer: Sufficient for response-based distillation
Custom PyTorch loops: Common for logit-based distillation
Distillation in the Modern LLM Era
In 2024-2025, distillation looks different from the 2019-era DistilBERT days. Key trends:
Response-based dominates: Because closed-source teachers (GPT-4, Claude) are common. Logit access is rare.
Synthetic data is the bridge: "Distillation" often means "use teacher to generate massive synthetic dataset, then SFT student on it." The student isn't directly imitating the teacher's distribution; it's training on the teacher's outputs as if they were ground truth.
Distillation + RL combo: Phi-3 used heavy distillation + careful curation. DeepSeek-R1-Distill used distillation then more GRPO.
Specialized over general: Often distill specific capabilities (math, code, instruction-following) rather than general intelligence.
Quality of curation > scale of data: A few thousand carefully filtered teacher outputs can beat millions of unfiltered ones.
3. Concrete Example for Google Colab
Goal: Distill GPT-4 (or Claude) reasoning capability into a small Qwen2.5-1.5B model, focused on math word problems.
This is a real, practical, fashionable distillation task in 2025.
The Setup
Teacher: GPT-4 or Claude 3.5 Sonnet (via API)
Strong math reasoner
Black-box (API only, no logits)
Will use response-based distillation
Student: Qwen2.5-1.5B-Instruct
Small enough for Colab fine-tuning
Already instruction-tuned (good starting point)
Will be trained via LoRA + SFT on teacher outputs
Dataset: GSM8K + MATH problems
~10,000 math word problems
Will generate teacher solutions for each
The Plan Step-by-Step
Step 1 — Environment: Install openai (or anthropic), transformers, peft, trl, accelerate, datasets, math-verify. Get API key for teacher. Mount Drive.
Step 2 — Curate prompts: Take ~5,000 problems from GSM8K + MATH datasets. Each has a question and ground-truth answer (you'll use ground truth for filtering, not training).
Step 3 — Generate teacher solutions:
For each problem, send to GPT-4 with prompt like:
Solve this math problem. Show your reasoning step-by-step inside <think>...</think> tags, then give the final numeric answer inside <answer>...</answer> tags.

Problem: {problem}

Save GPT-4's full response (including reasoning).
API cost: ~$30-50 for 5,000 problems with GPT-4. Cheaper with GPT-4o or Claude Haiku.
Step 4 — Filter teacher outputs:
Critical step — filter by correctness:
Parse final numeric answer from each teacher response
Compare to ground truth
Keep only correct ones (~85-90% of teacher responses are correct on these benchmarks)
Final dataset: ~4,000-4,500 high-quality (problem, reasoning + answer) pairs
This filtering is what makes distillation work — you're not just imitating the teacher, you're imitating the teacher when it's correct.
Step 5 — Format for SFT:
Apply Qwen's chat template:
<|im_start|>system
You are a helpful math tutor.<|im_end|>
<|im_start|>user
{problem}<|im_end|>
<|im_start|>assistant
{teacher_reasoning_and_answer}<|im_end|>

Step 6 — Configure LoRA:
r=16, alpha=32
target_modules = all linear layers
dropout=0.05
Step 7 — Configure SFTTrainer:
learning_rate: 2e-4
batch_size: 2, grad_accum: 8 → effective 16
epochs: 2-3
warmup_ratio: 0.05
lr_scheduler: cosine
bf16: True
gradient_checkpointing: True
max_seq_length: 2048 (math reasoning can be long)
Note: This is just SFT — the data happens to come from a teacher. No special distillation loss needed for response-based.
Step 8 — Train:
trainer = SFTTrainer(...)
trainer.train()

Time on T4: ~2-4 hours for 4500 examples × 3 epochs. Watch:
Training loss: drops from ~2.0 to ~0.6
Validation loss: should track training
Sample generations every 100 steps to check quality
Step 9 — Evaluate:
On GSM8K test set (1,319 problems):
Generate solution from your distilled model
Extract final answer
Compare to ground truth
Report accuracy
Compare:
Base Qwen2.5-1.5B-Instruct: ~50% accuracy
Your distilled model: hopefully 65-75%
GPT-4 (teacher): ~94%
You won't match the teacher — that's normal — but the gap should be much smaller than the gap between base student and teacher.
Step 10 — Compare reasoning quality:
Manually inspect 20 sample solutions from base and distilled. The distilled should:
Show explicit step-by-step reasoning
Use the <think> and <answer> format
Have more correct arithmetic
Match teacher's reasoning style
Step 11 — Save:
Save LoRA adapter. ~150 MB. You now have a tiny math reasoning model.
Alternative: Reasoning Distillation from DeepSeek-R1
A more 2025-style example. Same approach, but:
Teacher: DeepSeek-R1 (open weights! you can run it or use it via API)
Why it's special: R1 produces very long chain-of-thought with self-reflection. Distilling this produces small models with reasoning behavior they couldn't develop from scratch.
This is exactly how DeepSeek-R1-Distill-Qwen-1.5B was made — they distilled R1's reasoning traces into Qwen2.5-1.5B and got a tiny but capable reasoning model.
The plan is similar — generate reasoning traces with R1, filter for correctness, SFT the student on them.
What You'd Observe
Loss curve: Smooth descent, validation tracking
Reasoning emergence: Distilled model starts producing chain-of-thought even though base didn't reliably do so
Math accuracy: Significant improvement on GSM8K
General capabilities: Slight drop on MMLU/other (specialization tradeoff)
Inference cost: Roughly same speed as base Qwen2.5-1.5B but much more capable on math
What Could Go Wrong
Teacher outputs poor quality: Filter more aggressively, or use a better teacher
Reasoning style not transferring: Make sure teacher's chain-of-thought is in training data, not just final answers
Student overfits: Reduce epochs, more diverse data
Catastrophic forgetting on non-math: Mix in some general data
Format inconsistency: Be very explicit about format in teacher prompts
Hallucination inheritance: Filter teacher outputs more aggressively for correctness
4. Pros and Cons
Pros
Dramatic cost reduction. A 7B distilled model can replace a 70B teacher in production. 10x cheaper inference, 10x faster.
Production economics. Most production deployments use distilled models. It's the bridge from frontier research to actual product.
Preserves teacher's capabilities surprisingly well. Modern distillation gets 80-95% of teacher's quality at 10% of size.
Enables edge deployment. Distilled tiny models can run on phones, browsers, IoT. Frontier models can't.
Specialization is cheap. Easy to distill specific capabilities (math, code, function calling) without paying for general intelligence.
Transfers emergent behaviors. Reasoning, self-reflection, format adherence — abilities that emerged in teacher transfer to student. Hard to achieve via training small models from scratch.
Compatible with everything. Use after distillation: more SFT, DPO, GRPO. Distillation is often the foundation, not the final step.
Works with closed-source teachers. Response-based distillation lets you use GPT-4 or Claude as teachers without needing their weights.
Synthetic data generator. A good teacher can generate vast amounts of training data. This is how many modern small models are trained.
Improves data efficiency. Student learns more per example because teacher signal is richer than ground-truth labels alone.
Fast iteration. Generate data once, train multiple student variants quickly.
Democratization. Small models can match large model capability in narrow domains. Makes AI more accessible.
Cons
Capped by teacher quality. Student can't exceed teacher (except in rare cases via RL or scaling beyond). If teacher hallucinates, student inherits hallucinations.
Inheriting teacher's biases. All systematic teacher errors transfer. If GPT-4 has a quirk, your distilled model has it too.
Synthetic data drift. Heavy reliance on teacher-generated data can produce models that "feel" different from human-trained ones — sometimes called "AI-flavored" responses.
Quality plateau. After a point, distillation doesn't help — student is bottlenecked by capacity, not by knowledge.
Loss of diversity. Student tends to be less diverse than teacher; loses the "long tail" of teacher capabilities.
Specialization sacrifices generality. Aggressive distillation on one task often hurts other tasks (alignment tax-like effect).
Expensive teacher inference. Generating training data requires running the teacher many times. Cost matters — distilling from GPT-4 for 1M examples could cost thousands of dollars in API fees.
Legal/licensing concerns. Some teacher APIs (especially closed-source) explicitly forbid using their outputs to train competing models. OpenAI's terms prohibit this. Many real distillations operate in this legal grey area.
Doesn't help with new capabilities. If teacher can't do something, distillation can't make student do it. Need different training for novel abilities.
Filtering is critical and tedious. Bad teacher outputs degrade student. Quality filtering is unglamorous but essential.
Architecture mismatch issues. Different tokenizers, dimensions, layer counts limit which distillation methods work.
Doesn't naturally combine with PEFT. Logit-based distillation with LoRA is awkward — you need full student in memory anyway for backprop through the loss.
Hard to evaluate fully. Teacher might be wrong in subtle ways you only discover after deployment.
Doesn't address the data hunger problem. You still need lots of prompts/examples — distillation just makes the labels better.
5. Evaluation Metrics
Distillation evaluation has its own structure because you're comparing to two references: the teacher and a baseline.
Core Comparison Metrics
The fundamental question of distillation: how close to teacher quality did we get, and how much better than baseline?
You need three numbers:
Teacher performance on the target benchmark (upper bound)
Baseline performance (same-size model without distillation — either base or naively fine-tuned)
Student performance (your distilled model)
The "distillation efficiency" is: (Student - Baseline) / (Teacher - Baseline)
If teacher is 90%, baseline is 50%, student is 75%: efficiency = (75-50)/(90-50) = 62.5% of the gap closed.
Task-Specific Metrics
Use whatever metric fits your task:
For chat/instruction:
MT-Bench, AlpacaEval, Arena-Hard
Win rate against teacher (does student match teacher's quality?)
Win rate against baseline (did distillation actually help?)
For math:
GSM8K, MATH, AIME accuracy
Pass@1 and Pass@k
For code:
HumanEval, MBPP pass@1
LiveCodeBench
For reasoning:
MMLU-Pro, GPQA, ARC-Challenge, BBH
For classification:
Accuracy, F1, AUC
For summarization:
ROUGE, BERTScore against teacher's summaries
Teacher-Student Agreement Metrics
These measure how closely the student mimics the teacher:
Output match rate: Percentage of prompts where student's output matches teacher's exactly (for classification or short-answer tasks).
Semantic similarity: BERTScore or embedding similarity between student and teacher responses on same prompts.
Win rate against teacher: Have LLM judge score student vs teacher pairwise. Distilled model often wins 20-40% (impressive given size difference).
KL divergence (for logit distillation): How much student's predicted distribution differs from teacher's. Lower = closer mimicking.
Capability Preservation Metrics
Did distillation specialize at the cost of other abilities?
MMLU: General knowledge
HellaSwag, ARC: Reasoning
TruthfulQA: Truthfulness
Performance on non-distilled tasks
A good distillation maintains most general capability while excelling at distilled capability.
Efficiency Metrics
Distillation's whole point is efficiency:
Inference latency: Student should be dramatically faster. Measure tokens/second.
Memory footprint: Student model size in GB.
Cost per million tokens: API-equivalent cost calculation.
Throughput: Tokens per second per dollar of hardware.
Report these clearly — they justify why you distilled.
Diversity Metrics
A common distillation failure: student becomes too peaked, less diverse than teacher.
Distinct-n: Diversity of n-grams across generated outputs.
Self-BLEU: How similar are different outputs from student? Lower diversity = higher self-BLEU.
Output length distribution: Compare student's response lengths to teacher's. Big mismatch indicates issues.
Data-Quality Diagnostics
The training-time analog of student quality:
Teacher output filtering rate: What percentage of teacher outputs did you reject during data prep? Healthy: 10-30%. If 50%+ rejected, teacher isn't reliable enough for your task.
Teacher-correctness rate on training data: For verifiable tasks, what percentage of teacher's outputs were correct? This is the upper bound for what student can learn.
Data diversity: Are training prompts diverse enough to cover the capability you want?
Domain-Specific Custom Evaluation
For real distillation projects, build a custom eval matching your production:
500-1000 representative prompts
Comparison: teacher, base small model, distilled model
Domain-expert scoring
Specific failure mode tracking (hallucinations, formatting, etc.)
Robustness Metrics
Student might match teacher on benchmarks but fail in production:
Out-of-distribution generalization: Does student handle prompts unlike training data?
Adversarial robustness: Can student be tricked easily?
Calibration: Does student's confidence correlate with correctness? Distillation can hurt calibration.
Safety: Did distillation transfer teacher's safety behaviors, or break them? Distilled models can be less safe than teachers because safety training is often subtle.
Production Metrics
Post-deployment:
User satisfaction (CSAT, ratings)
Task completion rate
Latency at scale
Cost reduction realized
Refusal rate
Drift over time
What to Highlight in Interviews
When asked about distillation evaluation:
The three-way comparison: "Teacher: 90% accuracy. Baseline (untuned student): 50%. Distilled student: 76%. We closed 65% of the capability gap."


Efficiency justification: "Distilled model is 10x faster than teacher, 1/10th the memory. Production cost dropped from $0.04/query to $0.004/query."


Filtering rigor: "We generated 50K teacher responses, kept only the 38K that passed correctness verification — quality of filtering matters more than quantity."


Capability preservation: "MMLU only dropped 2 points after math distillation — minor general-capability tax for specialized math gain."


Agreement metrics: "Student-teacher win rate of 32% — student loses to teacher on most prompts but wins on a meaningful fraction, suggesting effective knowledge transfer."


Diversity check: "Distinct-2 on outputs matched teacher within 5% — no mode collapse."


Domain custom eval: "On our 500-prompt production eval, distilled model scored 7.8/10 vs teacher's 8.5 — within acceptable threshold for 10x cost reduction."


The sophisticated answer: "Distillation evaluation is inherently comparative — you need teacher performance as upper bound and baseline as lower bound to measure efficiency. Beyond accuracy, you need agreement metrics (how closely you mimic the teacher), preservation metrics (did you keep general capability), and efficiency metrics (the whole reason you distilled). The most important quality lever in distillation isn't actually evaluation — it's the data filtering during training. Aggressive correctness filtering of teacher outputs often improves student quality more than any architectural choice."
This shows you understand distillation as primarily a data engineering problem, not just a model training problem.

How Distillation Combines with Other Techniques
Distillation isn't a replacement for SFT, DPO, or GRPO — it's often the first step in a pipeline:
Common pipelines:
Pre-training → Distillation → SFT → DPO (general chat model)
Pre-training → SFT → GRPO → Distillation into smaller model (DeepSeek-R1-Distill approach)
Distillation → DPO (Phi-3 style)
SFT → Distillation → Further SFT (cascade)
Distillation is orthogonal to the alignment methods we covered. You distill to make a smaller model, then align it with DPO/GRPO/RLHF if needed.
The Complete Production Picture
For interview impact, here's how distillation fits in a realistic 2025 production pipeline:
1. Pretrained Base Model (open-source: Qwen, Llama)
        ↓
2. Continued Pre-Training on Domain Data (optional)
        ↓
3. SFT on Instruction Data
        ↓
4. DPO for chat quality (or GRPO for reasoning)
        ↓ 
5. THIS IS A FULL-SIZE MODEL — TOO EXPENSIVE
        ↓
6. Distillation into smaller architecture
        ↓
7. SFT + DPO on distilled student to recover any lost quality
        ↓
8. PRODUCTION-READY SMALL MODEL

Distillation is what bridges the gap between "what we can train" and "what we can serve."

We're Done
That's all 8 techniques covered in depth:
✅ #1 Full Fine-Tuning — the baseline ✅ #2 LoRA — the default PEFT method ⏭️ #3 QLoRA — skipped (LoRA + 4-bit quantized base) ✅ #4 SFT — data-prep paradigm ✅ #5 DPO — dominant alignment method ✅ #6 RLHF (PPO) — original alignment, frontier labs ✅ #7 GRPO — reasoning models ✅ #8 Distillation — production economics
For your interview prep, the synthesis to remember:
These 8 techniques aren't competitors — they're building blocks of a modern LLM training pipeline. A real production model uses several:
Pre-trained base → SFT with LoRA/QLoRA → DPO or GRPO → optionally Distillation into smaller model → repeat SFT/DPO on student
Understanding when to use each, and how they compose, is what makes you sound like someone who's actually built these systems rather than someone who's just read about them.
Want me to:
Do a quick recap/summary of all 8 with a comparison matrix?
Walk through the QLoRA details we skipped?
Cover any specific topic interviewers commonly probe (data quality, evaluation, debugging, scaling)?
Build a mock interview Q&A session covering all 8 techniques?





