# Sourced by bgrun and bg-offload. Keep this allowlist to bounded checks.
# Recognize only the command position (including common uv run and Python
# script forms). An ambiguous wrapper falls through to ordinary CI policy.
bg_is_cheap_local() {
  [ "$#" -gt 0 ] || return 1
  if [ "${1##*/}" = uv ] && [ "${2:-}" = run ]; then
    shift 2
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --with|--with-editable|--with-requirements|--python|-p|--project|--directory)
          [ "$#" -ge 2 ] || return 1
          shift 2 ;;
        --with=*|--with-editable=*|--with-requirements=*|--python=*|--project=*|--directory=*|--no-project|--no-sync|--locked|--frozen|--isolated|--offline)
          shift ;;
        --) shift; break ;;
        -*) return 1 ;;
        *) break ;;
      esac
    done
  fi
  local program="${1:-}"
  case "${program##*/}" in
    python3|python)
      program="${2:-}"
      case "$program" in -*|"") return 1 ;; esac
      shift
      program="${program%.py}"
      ;;
  esac
  local arg
  for arg in "${@:2}"; do
    case "$arg" in --watch|--watch=*) return 1 ;; esac
  done
  case "${program##*/}" in
    ade-lint|instruction-lint|changelog-fold|actionlint|zizmor) return 0 ;;
    ruff)
      for arg in "${@:2}"; do
        case "$arg" in -w*|-[!-]*w*) return 1 ;; esac
      done
      shift
      # Ruff accepts global options before its subcommand.
      while [ "$#" -gt 0 ]; do
        case "$1" in
          --config) [ "$#" -ge 2 ] || return 1; shift 2 ;;
          --) shift; break ;;
          -*) shift ;;
          *) break ;;
        esac
      done
      [ "${1:-}" != server ]
      ;;
    ade-queue) [ "${2:-}" = build ] && [ "${3:-}" = --check ] ;;
    *) return 1 ;;
  esac
}
