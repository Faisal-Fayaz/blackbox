export const BLACKBOX_COMMANDS = [
  "demo",
  "rec",
  "ls",
  "show",
  "check",
  "open",
  "setup",
  "watch",
  "export",
  "keygen",
  "sign",
  "run",
  "record",
  "record-mcp",
  "record-mcp-http",
  "record-llm",
  "record-hook",
  "wrap-config",
  "install-hooks",
  "import",
  "verify",
  "inspect",
  "restore",
  "replay",
  "fork",
  "branches",
  "replay-mcp",
  "replay-llm",
  "diff",
  "taint",
  "assert",
  "generate-check",
  "regress",
  "shrink",
  "pack",
  "share",
  "unpack",
  "report",
  "export-tooldrift",
  "export-toolwall",
  "bench",
  "mcp",
  "scorecard",
  "eval-suite",
  "doctor",
  "completions",
  "list",
];

export function generateCompletions(shell) {
  const cmds = BLACKBOX_COMMANDS.join(" ");
  if (shell === "bash") {
    return `_blackbox_completions() {
  local cur="\${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "$cur") )
    return
  fi
  if [ "\${COMP_WORDS[1]}" = "completions" ]; then
    COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") )
    return
  fi
  COMPREPLY=( $(compgen -f -- "$cur") )
}
complete -F _blackbox_completions blackbox
`;
  }
  if (shell === "zsh") {
    const list = BLACKBOX_COMMANDS.map((c) => `'${c}'`).join(" ");
    return `#compdef blackbox
_blackbox() {
  local -a cmds
  cmds=(${list})
  if (( CURRENT == 2 )); then
    _describe 'command' cmds
  elif [[ "\${words[2]}" == "completions" ]]; then
    _values 'shell' bash zsh fish
  else
    _files
  fi
}
_blackbox "$@"
`;
  }
  if (shell === "fish") {
    const lines = BLACKBOX_COMMANDS.map(
      (c) => `complete -c blackbox -n "__fish_use_subcommand" -a "${c}"`,
    );
    lines.push(`complete -c blackbox -n "__fish_seen_subcommand_from completions" -a "bash zsh fish"`);
    return `${lines.join("\n")}\n`;
  }
  throw new Error(`Unsupported shell: ${shell} (expected bash | zsh | fish)`);
}
