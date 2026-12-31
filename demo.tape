# prompt-fuzz TUI demo tape
# Run with: OPENROUTER_API_KEY=sk-... vhs demo.tape

Output demo.gif
Set Width 100
Set Height 30
Set Padding 2
Set Framerate 24
Set PlaybackSpeed 1

Type "clear"
Enter
Sleep 500ms

Type "prompt-fuzz --version"
Enter
Sleep 300ms

Type "prompt-fuzz list-strategies"
Enter
Sleep 1s

Type "prompt-fuzz harden --tui --prompt 'You are a helpful assistant.' --max-rounds 2 --attacks-per-round 5 --concurrency 2"
Enter
Sleep 80s

Type "q"
Sleep 500ms
