package main

import (
	"io"
	"strings"
)

func runCompletion(sys *system, args []string) int {
	fs := newFlagSet("completion", "<bash|zsh>",
		"Generate a shell completion script for udns-server (bash or zsh).")
	fs.argument = "<bash|zsh>"
	if code, done := fs.parse(sys, args); done {
		return code
	}
	switch strings.ToLower(strings.TrimSpace(fs.value)) {
	case "bash":
		writeBashCompletion(sys.stdout)
		return exitOK
	case "zsh":
		writeZshCompletion(sys.stdout)
		return exitOK
	default:
		code, _ := fs.fail(sys, programName+" completion: unsupported shell "+fs.value+" (use bash or zsh)\n")
		return code
	}
}

func writeBashCompletion(w io.Writer) {
	_, _ = io.WriteString(w, `# bash completion for udns-server
# Source this output in ~/.bashrc or install it in /etc/bash_completion.d/udns-server.

_udns_server() {
    local cur prev cword words
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local top_cmds="serve status admin backup completion config debug group healthcheck licenses query-log server version zone help"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${top_cmds}" -- "${cur}") )
        return 0
    fi

    local cmd="${COMP_WORDS[1]}"
    local sub="${COMP_WORDS[2]}"

    if [[ ${COMP_CWORD} -eq 2 ]]; then
        case "${cmd}" in
            admin)      COMPREPLY=( $(compgen -W "reset-password" -- "${cur}") ); return 0 ;;
            backup)     COMPREPLY=( $(compgen -W "create list verify restore" -- "${cur}") ); return 0 ;;
            completion) COMPREPLY=( $(compgen -W "bash zsh" -- "${cur}") ); return 0 ;;
            config)     COMPREPLY=( $(compgen -W "check" -- "${cur}") ); return 0 ;;
            debug)      COMPREPLY=( $(compgen -W "on off" -- "${cur}") ); return 0 ;;
            group)      COMPREPLY=( $(compgen -W "secret" -- "${cur}") ); return 0 ;;
            query-log)  COMPREPLY=( $(compgen -W "on off" -- "${cur}") ); return 0 ;;
            server)     COMPREPLY=( $(compgen -W "remove" -- "${cur}") ); return 0 ;;
            zone)       COMPREPLY=( $(compgen -W "check mem resync notify" -- "${cur}") ); return 0 ;;
            serve)      COMPREPLY=( $(compgen -W "--config -h --help" -- "${cur}") ); return 0 ;;
            status)     COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") ); return 0 ;;
            healthcheck) COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") ); return 0 ;;
            version)    COMPREPLY=( $(compgen -W "--json -h --help" -- "${cur}") ); return 0 ;;
            licenses)   COMPREPLY=( $(compgen -W "-h --help" -- "${cur}") ); return 0 ;;
        esac
    fi

    case "${prev}" in
        --config)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
        --format)
            COMPREPLY=( $(compgen -W "auto bind route53 cloudflare gcp azure technitium" -- "${cur}") )
            return 0
            ;;
        --denial)
            COMPREPLY=( $(compgen -W "nsec nsec3" -- "${cur}") )
            return 0
            ;;
    esac

    case "${cmd}:${sub}" in
        zone:check)
            if [[ "${cur}" == -* ]]; then
                COMPREPLY=( $(compgen -W "--zone --format --json -h --help" -- "${cur}") )
            else
                COMPREPLY=( $(compgen -f -- "${cur}") )
            fi
            ;;
        zone:mem)
            if [[ "${cur}" == -* ]]; then
                COMPREPLY=( $(compgen -W "--config --zone --format --denial --keys --json -h --help" -- "${cur}") )
            else
                COMPREPLY=( $(compgen -f -- "${cur}") )
            fi
            ;;
        zone:resync|zone:notify)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            ;;
        config:check)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            ;;
        backup:create|backup:list|backup:verify|backup:restore)
            if [[ "${cur}" == -* ]]; then
                COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            else
                COMPREPLY=( $(compgen -f -- "${cur}") )
            fi
            ;;
        query-log:on|debug:on)
            COMPREPLY=( $(compgen -W "--config --for --zone --json -h --help" -- "${cur}") )
            ;;
        query-log:off|debug:off|admin:reset-password|server:remove)
            COMPREPLY=( $(compgen -W "--config --zone --json -h --help" -- "${cur}") )
            ;;
    esac
    return 0
}

complete -F _udns_server udns-server
`)
}

func writeZshCompletion(w io.Writer) {
	_, _ = io.WriteString(w, `#compdef udns-server
# zsh completion for udns-server
# Place in a directory listed in $fpath as _udns-server.

_udns_server() {
    local -a top_commands
    top_commands=(
        'serve:start the server'
        'status:show local server and synchronization status'
        'admin:administrative operations'
        'backup:encrypted backup operations'
        'completion:generate shell completion script'
        'config:configuration utilities'
        'debug:toggle DNS and API debug logging'
        'group:group secret management'
        'healthcheck:exit with 0 if the running server is ready'
        'licenses:show third-party licenses and notices'
        'query-log:toggle DNS query logging'
        'server:cluster server management'
        'version:show version, commit and platform'
        'zone:zone validation, memory estimation and transfer commands'
        'help:show usage information'
    )

    if (( CURRENT == 2 )); then
        _describe -t commands 'udns-server command' top_commands
        return
    fi

    case "$words[2]" in
        admin)
            local -a subcmds=('reset-password:give an account a temporary password')
            if (( CURRENT == 3 )); then _describe -t commands 'admin subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
            ;;
        backup)
            local -a subcmds=(
                'create:create an encrypted backup now'
                'list:list local and S3 backups'
                'verify:verify integrity of a backup file'
                'restore:restore a backup into a new group or a single zone'
            )
            if (( CURRENT == 3 )); then _describe -t commands 'backup subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]' '*:file:_files'
            ;;
        completion)
            local -a shells=('bash:Bash completion script' 'zsh:Zsh completion script')
            if (( CURRENT == 3 )); then _describe -t shells 'shell' shells; fi
            ;;
        config)
            local -a subcmds=('check:validate the configuration and show it, without secrets')
            if (( CURRENT == 3 )); then _describe -t commands 'config subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
            ;;
        debug)
            local -a subcmds=('on:enable temporary debug logging' 'off:disable debug logging')
            if (( CURRENT == 3 )); then _describe -t commands 'debug subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--for[duration]:duration:' '--json[print as JSON]'
            ;;
        group)
            local -a subcmds=('secret:generate a new group secret')
            if (( CURRENT == 3 )); then _describe -t commands 'group subcommand' subcmds; fi
            ;;
        query-log)
            local -a subcmds=('on:enable DNS query logging' 'off:disable DNS query logging')
            if (( CURRENT == 3 )); then _describe -t commands 'query-log subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--for[duration]:duration:' '--zone[zone name]:zone:' '--json[print as JSON]'
            ;;
        server)
            local -a subcmds=('remove:remove a server from the group')
            if (( CURRENT == 3 )); then _describe -t commands 'server subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
            ;;
        zone)
            local -a subcmds=(
                'check:validate a zone or import file offline'
                'mem:estimate memory usage for a zone or file'
                'resync:trigger an immediate refresh/AXFR for a secondary zone'
                'notify:send a manual DNS NOTIFY for a primary or catalog zone'
            )
            if (( CURRENT == 3 )); then _describe -t commands 'zone subcommand' subcmds; return; fi
            case "$words[3]" in
                check)
                    _arguments \
                        '--zone[zone origin name]:zone:' \
                        '--format[input format]:format:(auto bind route53 cloudflare gcp azure technitium)' \
                        '--json[print as JSON]' \
                        '*:zone file:_files'
                    ;;
                mem)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--zone[zone origin name]:zone:' \
                        '--format[input format]:format:(auto bind route53 cloudflare gcp azure technitium)' \
                        '--denial[DNSSEC denial mode]:denial:(nsec nsec3)' \
                        '--keys[number of DNSSEC keys]:keys:' \
                        '--json[print as JSON]' \
                        '*:zone or file:_files'
                    ;;
                resync|notify)
                    _arguments '--config[configuration file]:file:_files' '--json[print as JSON]' '*:zone:'
                    ;;
            esac
            ;;
        serve)
            _arguments '--config[configuration file]:file:_files'
            ;;
        status|healthcheck)
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
            ;;
        version)
            _arguments '--json[print as JSON]'
            ;;
    esac
}

compdef _udns_server udns-server
`)
}
