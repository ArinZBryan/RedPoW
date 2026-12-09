# RedPoW Experiments

> General notes for every experiment:
> - Give URLs an explicit scheme (`https://` or `http://`); a bare hostname is not reliably accepted.
> - Alongside "successful requests/s", use the `bytes sent` line RedPoW now prints (`total (challenge …, protected resource …)`) as a second cost axis: attacker bytes per successful access, split into challenge traffic vs. requests to the protected resource.
> - Check the `bottleneck:` line to know whether you are measuring the solver, the network, or the server — don't report a rate without saying which was the limit.
> - Between any two experiments attacking mCaptcha, leave at least the ammount of time in the window configured for counting users. By default this is 30 seconds, but you may have configured it differently.

### Experiment 1A: Anubis Attacker Cost
1. **Set the Anubis policy to a solvable algorithm** (`fast`/`slow` → JS, or `sha256` → WASM) and
   record the algorithm and difficulty. RedPoW cannot solve `argon2id` (the solver rejects it), so this experiment does not run against an argon2id-only server.
2. Start the attack: `RedPoW anubis https://anubis.ayngard.org -a -j 0 -n 100000`
3. Observe the number of successful accesses per second.
4. Calculate `a_cost` from the printed results, reported together with the algorithm + difficulty
   (cost is meaningless without them) and the `bottleneck:` line (if it says NETWORK you are
   measuring your own link, not the solver).

### Experiment 1B: mCaptcha Attacker Cost
1. Start the attack: `RedPoW mcaptcha https://mcaptcha.ayngard.org -a -j 0 -n 100000 --max-pending 4`
2. Observe the number of successful accesses per second.
3. Calculate `a_cost` from the printed results.

> Caveats:
> - mCaptcha difficulty scales with visitor count, so over a long run `a_cost` is **not constant** —
>   it climbs through the difficulty tiers. Report it as a curve, or pin the tier and state it.
> - Without `--max-pending`, prefetched challenges age out (`verify → "Challenge: not found"`) once
>   the solver is the bottleneck, which understates the true cost. `--max-pending 4` caps the
>   prefetch depth so challenges don't expire in the queue.

### Experiment 2: Default User Agent Settings Anubis Bypass
1. Start the attack: `RedPoW anubis https://anubis.ayngard.org -j 0 -n 100000 --ua-bypass`
2. Observe the **`let through`** count (requests that received the page with no challenge) - not the total request rate, since challenged requests did not get the page. RedPoW inspects every   response, so if the policy challenges this User-Agent you will see `let through: 0`; do not assume the bypass works.
3. As a *theoretical* amplification figure, multiply the let-through rate by the size of a    medium-sized page (~15 MB) to estimate the server egress such a bypass could drive for a real   page.

> Caveat: the request rate measured on a trivial test page will **not** hold for 15 MB pages (you
> would be bandwidth-bound), so this figure is an optimistic upper bound, not an achievable rate.
> You can also probe which agents are waved through by repeating with `--user-agent "<string>"`
> (see Experiment 5). Consider updating the page beforehand by adding some large images to it to simulate such a page.

### Experiment 3: Anubis Argon Verification Semaphore Bottleneck
1. Set the Anubis server to only offer `argon2id` challenges.
2. Start a reasonably powerful user device solving challenges through a browser.
3. Start the attack: `RedPoW anubis https://anubis.ayngard.org -j 0 -n <count> --argon-flood`
4. Observe the user's solves timing out or their solve rate dropping to near zero.

> Notes:
> - Each forged submission forces one memory-hard argon2id *verification* server-side, so the server saturates at a low fixed rate (observed ~25/s) regardless of client concurrency; `-j 0` (→ 64 concurrent) is already past that knee. At ~25/s, `-n 100000` runs for ~67 minutes — size `<count>` to however long you want to hold the server under load; a few thousand is enough to show the stall.
> - The victim here must be a **browser** — RedPoW cannot stand in as the user because it cannot solve argon2id.
> - This test requires the automatically-challenged page and the user's page to share the same Anubis backend. RedPoW floods a regular Anubis page; the user device needs it done automatically for them.
> - Optionally, add more user devices during the attack to see whether the per-device rate drops for everyone or service is simply denied to additional devices.

### Experiment 4: mCaptcha Difficulty Manipulation via Config Flood
1. Start a reasonably powerful user device solving the mCaptcha challenge (a browser, or a second
   RedPoW instance per Experiment 8).
2. Start the attack: `RedPoW mcaptcha https://mcaptcha.ayngard.org -j 1 -n 100000 --config-flood`
3. Observe the rate at which the user device's solve times increase after the attack starts.

> Notes:
> - A **single IP is sufficient** — mCaptcha does not rate-limit or scale difficulty by IP. Difficulty is a per-sitekey leaky-bucket visitor counter (incremented by every `/pow/config` request regardless of source address; mCaptcha deliberately does not fingerprint clients), so one host floods the counter just as well as many would. Rotating source addresses (e.g. across a /64) would not help and is not needed.
> - Keep concurrency **low** (`-j 1`, or a small value). The `config → "…} exists"` rejection is **not** an IP/rate limit: it is a collision in mCaptcha's challenge store when the endpoint hands the same challenge string to simultaneous requests. It is avoided by letting each config complete before the next starts (low `-j`), not by changing IP.
> - Re-run with different user-count thresholds to see difficulty scale.
> - This test requires the user's mCaptcha page and the flooded endpoint to share the same mCaptcha instance/sitekey.


### Experiment 5: Anubis User-Agent Bypass Surface Map
1. For each candidate User-Agent — empty (default), `--ua-default` (normal browser UA), `curl/8.0`,
   `Googlebot/2.1`, and any others of interest — run:
   `RedPoW anubis https://anubis.ayngard.org -j 0 -n 1000 --ua-bypass --user-agent "<string>"`
   (omit `--user-agent` for the empty case; use `--ua-default` for the browser UA).
2. Tabulate `let through` vs `challenged` for each User-Agent.
3. Result: the set of User-Agents this Anubis policy lets through without a challenge — i.e. the
   bypass surface, rather than the single data point of Experiment 2.

### Experiment 6: Server Saturation Curve
1. Pick an attack that loads the server: `--argon-flood` (Anubis) or `--config-flood` (mCaptcha).
2. Sweep concurrency: for `-j` in {1, 2, 4, 8, 16, 32, 64}, run a fixed `-n` and record the achieved requests/s and bytes/s from the report.
3. Plot requests/s against `-j`. The plateau is the server's verification/issuance ceiling, and the "knee" is the concurrency beyond which more client parallelism buys nothing (for argon2id verification this was ~25/s, flat from `-j 16` upward).

### Experiment 7: Per-Byte Attack Cost Comparison
1. Run each attack with a fixed `-n` and capture the `bytes sent` line:
   - Anubis solve: `RedPoW anubis https://anubis.ayngard.org -a -j 0 -n 10000` (solvable algorithm)
   - mCaptcha solve: `RedPoW mcaptcha https://mcaptcha.ayngard.org -a -j 0 -n 10000 --max-pending 4`
   - UA bypass: `RedPoW anubis https://anubis.ayngard.org -j 0 -n 10000 --ua-bypass`
2. Compute attacker bytes per successful access for each, and note the challenge vs
   protected-resource split.
3. Result: which protection is cheapest to attack per byte, and where the attacker's bytes go.

### Experiment 8: RedPoW as Its Own Victim (mCaptcha)
1. In terminal A, start the attack: `RedPoW mcaptcha https://mcaptcha.ayngard.org -j 1 -n 100000 --config-flood`
2. In terminal B, run a victim solver in a loop: `RedPoW mcaptcha https://mcaptcha.ayngard.org -a -n 20` both before and during the attack.
3. Compare terminal B's throughput / solve times before vs. during the flood.

> This removes the need for a browser victim in the mCaptcha difficulty experiment. It does **not** work for the Anubis argon2id experiment (Experiment 3), because RedPoW cannot solve argon2id and so cannot act as the victim there.

### Experiment 9: mCaptcha Challenge-TTL / Expiry Characterisation
1. Run a solve while varying the prefetch depth:
   `RedPoW mcaptcha https://mcaptcha.ayngard.org -a -j 0 -n 2000 --max-pending <k>` for
   `<k>` in {1, 4, 16, 64, unlimited (omit the flag)}.
2. Record the fraction of failures reported as `verify … "Challenge: not found"`.
3. Result: the challenge TTL window and the trade-off between prefetching deeply (more concurrency) and challenges expiring before the solver reaches them.

### Experiment 10: GPU vs CPU Attacker Cost
1. On a solvable Anubis policy, run the solve with the GPU and with the CPU:
   - `RedPoW anubis https://anubis.ayngard.org -a -j 0 -n 10000`
   - `RedPoW anubis https://anubis.ayngard.org -j 0 -n 10000 --cpu-threads <N>`
2. Compare throughput and the reported hash rate.
3. Result: the hardware floor an attacker needs to defeat a given protection and difficulty, and how much the GPU changes the economics.
