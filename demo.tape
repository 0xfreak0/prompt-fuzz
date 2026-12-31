# prompt-fuzz demo tape for VHS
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

Type "prompt-fuzz --prompt 'You are a helpful coding tutor. Never give medical advice.' --strategies roleplay --format text"
Enter
Sleep 50s

Sleep 2s
