# Demo recording with VHS (https://github.com/charmbracelet/vhs). Rebuild it with: make recording
# The chain is already running (make recording starts it first with make up); this shows make play.
Output docs/images/demo.mp4
Output demo/recording.txt
Require docker
Require make
Set Shell "bash"
Set FontSize 16
Set FontFamily "Menlo"
Set Width 1340
Set Height 820
Set Padding 24
Set TypingSpeed 45ms
Set Theme { "name": "Lindevoort", "background": "#FFFFFF", "foreground": "#1F2933", "cursor": "#0F4C5C", "selection": "#D7E7EA", "black": "#1F2933", "red": "#B3261E", "green": "#2E7D32", "yellow": "#8A6D00", "blue": "#0F4C5C", "magenta": "#6B3FA0", "cyan": "#0F4C5C", "white": "#5F6B73", "brightBlack": "#5F6B73", "brightRed": "#B3261E", "brightGreen": "#2E7D32", "brightYellow": "#8A6D00", "brightBlue": "#0F4C5C", "brightMagenta": "#6B3FA0", "brightCyan": "#0F4C5C", "brightWhite": "#1F2933" }
Hide
Type "export PS1='$ ' DEMO_TEMPO=0.25 DEMO_PAUSE=3.5 DEMO_WIDTH=120 && clear"
Enter
Sleep 1s
Show
Type "# Emulators, broker and cleaner are running (make up). Play the scenarios:"
Enter
Sleep 1s
Type "make play"
Sleep 600ms
Enter
Wait@300s /^\$\s*$/
Sleep 8s
