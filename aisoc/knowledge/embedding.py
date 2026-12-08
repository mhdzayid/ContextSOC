"""Pinned local embedding model and lossless source-span chunking."""
from __future__ import annotations
import re

MODEL_ID = 'sentence-transformers/all-MiniLM-L6-v2'
MODEL_REVISION = '1110a243fdf4706b3f48f1d95db1a4f5529b4d41'
MAX_INPUT_TOKENS = 240  # includes title prefix and tokenizer special tokens


def load_model(*, offline=False, cache_dir=None):
    import torch
    from sentence_transformers import SentenceTransformer
    torch.set_num_threads(min(4, max(1, torch.get_num_threads())))
    model = SentenceTransformer(MODEL_ID, revision=MODEL_REVISION, device='cpu',
                                cache_folder=str(cache_dir) if cache_dir else None,
                                local_files_only=offline, trust_remote_code=False)
    if model.max_seq_length < MAX_INPUT_TOKENS:
        raise ValueError(f'Model limit {model.max_seq_length} is below configured input limit')
    return model


def token_count(tokenizer, text):
    return len(tokenizer(text, add_special_tokens=True, truncation=False, verbose=False)['input_ids'])


def split_spans(text, prefix, tokenizer, max_tokens=MAX_INPUT_TOKENS, overlap=24):
    """Yield original character spans. No source words are replaced or discarded.

    Prefer sentence/newline endings near each boundary. Oversized sentences
    fall back to token offsets, with overlap. Verify complete character coverage
    and actual concatenated input length rather than a word/token ratio.
    """
    if not text or not text.strip():
        raise ValueError('Cannot embed an empty passage')
    room = max_tokens - token_count(tokenizer, prefix) - 4
    if room <= overlap + 8:
        raise ValueError('Embedding title leaves insufficient space for passage text')
    encoded = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True, truncation=False, verbose=False)
    offsets = encoded['offset_mapping']
    if not offsets:
        raise ValueError('Passage has no token offsets')
    spans = []
    start_token = 0
    while start_token < len(offsets):
        end_token = min(len(offsets), start_token + room)
        start_char = 0 if start_token == 0 else offsets[start_token][0]
        end_char = len(text) if end_token == len(offsets) else offsets[end_token][0]
        if end_token < len(offsets):
            near = start_char + int((end_char - start_char) * .70)
            breaks = [m.end() for m in re.finditer(r'(?<=[.!?])\s+|\n+', text) if near <= m.end() <= end_char]
            if breaks:
                chosen = breaks[-1]
                candidates = [i for i in range(start_token + 1, end_token + 1) if offsets[i-1][1] <= chosen]
                if candidates:
                    end_token = candidates[-1]
                    end_char = offsets[end_token][0]
        while token_count(tokenizer, prefix + text[start_char:end_char]) > max_tokens:
            end_token -= 1
            if end_token <= start_token:
                raise ValueError('Cannot fit even one source token in the embedding input')
            end_char = offsets[end_token][0]
        spans.append((start_char, end_char))
        if end_token == len(offsets):
            break
        start_token = max(start_token + 1, end_token - overlap)
    if spans[0][0] != 0 or spans[-1][1] != len(text) or any(b[0] > a[1] for a,b in zip(spans,spans[1:])):
        raise ValueError('Chunking failed source coverage validation')
    return spans
