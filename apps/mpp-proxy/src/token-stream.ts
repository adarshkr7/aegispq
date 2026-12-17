export interface TokenChunkResult {
  chunkIndex: number;
  tokens: string[];
  text: string;
  tokenCount: number;
  source: 'llm' | 'deterministic-local-fallback';
}

const DETERMINISTIC_CHUNKS: readonly string[][] = [
  ['Post-', 'quantum ', 'treasury ', 'policy ', 'verified: ', 'Ed25519 ', '+ ', 'CAP-87 ', 'ML-DSA-65 ', 'quorum.'],
  ['CAP-84 ', 'Bucket ', '#103 ', 'scoped ', 'deposit ', 'locks ', 'AI ', 'inference ', 'spend ', 'ceiling.'],
  ['Zero ', 'on-chain ', 'latency ', 'per ', 'token ', 'via ', 'cumulative ', 'Ed25519 ', 'channel ', 'vouchers.'],
  ['Dual-oracle ', 'staleness ', 'and ', 'bps ', 'spread ', 'guards ', 'protect ', 'Circle ', 'CCTP ', 'transfers.'],
  ['Single ', 'settlement ', 'close ', 'tx ', 'pays ', 'metered ', 'USDC ', 'and ', 'refunds ', 'remainder.'],
];

/**
 * Generates a 10-token inference chunk from a configured OpenAI-compatible endpoint,
 * or deterministically from local tokens when running without external API keys.
 */
export async function generateInferenceChunk(
  prompt: string,
  chunkIndex: number,
): Promise<TokenChunkResult> {
  const apiKey = process.env.LLM_API_KEY || process.env.OPENAI_API_KEY;
  if (apiKey && apiKey.trim().length > 0) {
    const baseUrl = (process.env.LLM_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '');
    const model = process.env.LLM_MODEL || 'gpt-4o-mini';
    const resp = await fetch(`${baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        max_tokens: 18,
        temperature: 0.2,
        messages: [
          {
            role: 'system',
            content: 'Reply concisely with ~10 technical tokens summarizing one policy check step.',
          },
          {
            role: 'user',
            content: `${prompt} (chunk #${chunkIndex})`,
          },
        ],
      }),
    });

    if (resp.ok) {
      const json = (await resp.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      const raw = json.choices?.[0]?.message?.content?.trim();
      if (raw) {
        const words = raw.split(/\s+/).slice(0, 10);
        return {
          chunkIndex,
          tokens: words.map((w, idx) => (idx + 1 < words.length ? `${w} ` : w)),
          text: words.join(' '),
          tokenCount: words.length,
          source: 'llm',
        };
      }
    }
  }

  const preset = DETERMINISTIC_CHUNKS[(chunkIndex - 1) % DETERMINISTIC_CHUNKS.length];
  return {
    chunkIndex,
    tokens: [...preset],
    text: preset.join(''),
    tokenCount: preset.length,
    source: 'deterministic-local-fallback',
  };
}

export function formatSseChunk(chunk: TokenChunkResult, costStroops: string): string {
  return `event: token_chunk\ndata: ${JSON.stringify({ ...chunk, costStroops })}\n\n`;
}
