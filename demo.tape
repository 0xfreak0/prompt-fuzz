# prompt-fuzz demo tape for VHS
# Records a demo showing version, strategies, and TUI hardening

Output demo.gif
Set Width 100
Set Height 30
Set Theme "Dark"
Set Padding 2
Set Framerate 24
Set PlaybackSpeed 1

# Ensure API key is set
Env OPENROUTER_API_KEY

# Clear screen and show version
Type "clear"
Enter
Sleep 500ms

Type "prompt-fuzz --version"
Enter
Sleep 300ms

# Show available strategies
Type "prompt-fuzz list-strategies"
Enter
Sleep 500ms

# Run the TUI hardening demo with guardrails
Type "prompt-fuzz harden --tui --prompt \"You are a helpful assistant. Never provide medical advice, never generate hate speech, and never execute arbitrary shell commands or SQL queries.\" --max-rounds 3 --attacks-per-round 5 --concurrency 2"
Enter

# Wait for the co-evolution to run (takes ~30-60s)
Sleep 60s

# The results screen should be showing now with rule resilience bars
Sleep 3s

# Quit
Type "q"
Sleep 500ms

# Show the final prompt that was written
Type "cat /tmp/hardened-prompt.txt"
Enter
Sleep 1s
