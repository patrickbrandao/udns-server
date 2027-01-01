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

    local top_cmds="serve status admin backup cert completion config debug group healthcheck licenses query-log server version zone help"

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
            cert)       COMPREPLY=( $(compgen -W "pull status renew" -- "${cur}") ); return 0 ;;
            completion) COMPREPLY=( $(compgen -W "bash zsh" -- "${cur}") ); return 0 ;;
            config)     COMPREPLY=( $(compgen -W "check" -- "${cur}") ); return 0 ;;
            debug)      COMPREPLY=( $(compgen -W "on off" -- "${cur}") ); return 0 ;;
            group)      COMPREPLY=( $(compgen -W "secret list show create delete attach detach" -- "${cur}") ); return 0 ;;
            query-log)  COMPREPLY=( $(compgen -W "on off" -- "${cur}") ); return 0 ;;
            server)     COMPREPLY=( $(compgen -W "remove" -- "${cur}") ); return 0 ;;
            zone)       COMPREPLY=( $(compgen -W "import export check mem resync notify generate" -- "${cur}") ); return 0 ;;
        esac
    fi

    case "${prev}" in
        --config|--output|--token-file|--ca-file)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
        --out)
            COMPREPLY=( $(compgen -d -- "${cur}") )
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
        --generate-mode)
            COMPREPLY=( $(compgen -W "dynamic expand" -- "${cur}") )
            return 0
            ;;
        --mode)
            COMPREPLY=( $(compgen -W "range cidr" -- "${cur}") )
            return 0
            ;;
        --override-mode)
            COMPREPLY=( $(compgen -W "rrtype owner" -- "${cur}") )
            return 0
            ;;
    esac

    case "${cmd}" in
        serve)
            COMPREPLY=( $(compgen -W "--config -h --help" -- "${cur}") )
            return 0
            ;;
        status)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            return 0
            ;;
        healthcheck)
            COMPREPLY=( $(compgen -W "--config --timeout --json -h --help" -- "${cur}") )
            return 0
            ;;
        version)
            COMPREPLY=( $(compgen -W "--json -h --help" -- "${cur}") )
            return 0
            ;;
        licenses)
            COMPREPLY=( $(compgen -W "-h --help" -- "${cur}") )
            return 0
            ;;
    esac

    case "${cmd}:${sub}" in
        zone:import)
            if [[ "${cur}" == -* ]]; then
                COMPREPLY=( $(compgen -W "--config --zone --format --generate-mode --overwrite --dry-run --json -h --help" -- "${cur}") )
            else
                COMPREPLY=( $(compgen -f -- "${cur}") )
            fi
            ;;
        zone:export)
            COMPREPLY=( $(compgen -W "--config --output --json -h --help" -- "${cur}") )
            ;;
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
            COMPREPLY=( $(compgen -W "--config --timeout --json -h --help" -- "${cur}") )
            ;;
        zone:generate)
            if [[ ${COMP_CWORD} -eq 3 ]]; then
                COMPREPLY=( $(compgen -W "list add delete preview" -- "${cur}") )
            else
                case "${COMP_WORDS[3]}" in
                    list)    COMPREPLY=( $(compgen -W "--config --view --json -h --help" -- "${cur}") ) ;;
                    add)     COMPREPLY=( $(compgen -W "--config --view --directive --mode --start --stop --step --lhs --ttl --type --rhs --cidr --template --separator --priority --disabled --comment --linked-pair --linked-zone --linked-view --suppress-paired-override --override-mode --expand-in-xfr --dry-run --json -h --help" -- "${cur}") ) ;;
                    delete)  COMPREPLY=( $(compgen -W "--config --view --id --json -h --help" -- "${cur}") ) ;;
                    preview) COMPREPLY=( $(compgen -W "--config --view --qname --ip --type --directive --mode --start --stop --step --lhs --ttl --rule-type --rhs --cidr --template --separator --linked-pair --linked-zone --linked-view --suppress-paired-override --override-mode --json -h --help" -- "${cur}") ) ;;
                esac
            fi
            ;;
        config:check)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            ;;
        group:secret)
            COMPREPLY=( $(compgen -W "--json -h --help" -- "${cur}") )
            ;;
        group:list)
            COMPREPLY=( $(compgen -W "--config --search --json -h --help" -- "${cur}") )
            ;;
        group:show)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            ;;
        group:create)
            COMPREPLY=( $(compgen -W "--config --description --disabled --allow-apex-ns --json -h --help" -- "${cur}") )
            ;;
        group:delete)
            COMPREPLY=( $(compgen -W "--config --force --json -h --help" -- "${cur}") )
            ;;
        group:attach)
            COMPREPLY=( $(compgen -W "--config --view --position --json -h --help" -- "${cur}") )
            ;;
        group:detach)
            COMPREPLY=( $(compgen -W "--config --view --materialize --json -h --help" -- "${cur}") )
            ;;
        backup:create|backup:list)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            ;;
        backup:verify)
            if [[ "${cur}" == -* ]]; then
                COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
            else
                COMPREPLY=( $(compgen -f -- "${cur}") )
            fi
            ;;
        backup:restore)
            if [[ "${cur}" == -* ]]; then
                COMPREPLY=( $(compgen -W "--config --new-group --zone --force --json -h --help" -- "${cur}") )
            else
                COMPREPLY=( $(compgen -f -- "${cur}") )
            fi
            ;;
        cert:pull)
            COMPREPLY=( $(compgen -W "--url --token --token-file --zone --cert --out --reload-cmd --once --watch --interval --ca-file --json -h --help" -- "${cur}") )
            ;;
        cert:status)
            COMPREPLY=( $(compgen -W "--config --zone --cert --json -h --help" -- "${cur}") )
            ;;
        cert:renew)
            COMPREPLY=( $(compgen -W "--config --zone --cert --timeout --json -h --help" -- "${cur}") )
            ;;
        query-log:on)
            COMPREPLY=( $(compgen -W "--config --zone --hours --json -h --help" -- "${cur}") )
            ;;
        query-log:off)
            COMPREPLY=( $(compgen -W "--config --zone --json -h --help" -- "${cur}") )
            ;;
        debug:on)
            COMPREPLY=( $(compgen -W "--config --hours --json -h --help" -- "${cur}") )
            ;;
        debug:off|admin:reset-password|server:remove)
            COMPREPLY=( $(compgen -W "--config --json -h --help" -- "${cur}") )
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
        'cert:zone and record TLS certificate operations (pull, status, renew)'
        'completion:generate shell completion script'
        'config:configuration utilities'
        'debug:toggle DNS and API debug logging'
        'group:group secret and reusable record group management'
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
            case "$words[3]" in
                create|list)
                    _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
                    ;;
                verify)
                    _arguments '--config[configuration file]:file:_files' '--json[print as JSON]' '*:file:_files'
                    ;;
                restore)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--new-group[restore all data into a fresh group]' \
                        '--zone[zone to restore]:zone:' \
                        '--force[overwrite existing data in data_dir]' \
                        '--json[print as JSON]' \
                        '*:file:_files'
                    ;;
            esac
            ;;
        cert)
            local -a subcmds=(
                'pull:pull a zone or record TLS certificate bundle with ETag/SHA-256 verification'
                'status:show local zone or record certificate status'
                'renew:trigger immediate check or renewal for a zone or record certificate'
            )
            if (( CURRENT == 3 )); then _describe -t commands 'cert subcommand' subcmds; return; fi
            case "$words[3]" in
                pull)
                    _arguments \
                        '--url[server API base URL (or UDNS_API_URL)]:url:' \
                        '--token[API bearer token (or UDNS_API_TOKEN)]:token:' \
                        '--token-file[file containing API bearer token]:file:_files' \
                        '--zone[DNS zone name]:zone:' \
                        '--cert[certificate identifier (default or record FQDN)]:cert:' \
                        '--out[output directory for PEM files and SHA256SUMS]:dir:_files -/' \
                        '--reload-cmd[shell command to execute after updating files]:cmd:' \
                        '--once[pull once and exit (default)]' \
                        '--watch[continuously poll on --interval]' \
                        '--interval[watch poll interval (default 5m)]:duration:' \
                        '--ca-file[custom CA PEM bundle for HTTPS]:file:_files' \
                        '--json[print as JSON]'
                    ;;
                status)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--zone[DNS zone name]:zone:' \
                        '--cert[certificate identifier (default or record FQDN)]:cert:' \
                        '--json[print as JSON]'
                    ;;
                renew)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--zone[DNS zone name]:zone:' \
                        '--cert[certificate identifier (default or record FQDN)]:cert:' \
                        '--timeout[operation timeout]:duration:' \
                        '--json[print as JSON]'
                    ;;
            esac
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
            case "$words[3]" in
                on)
                    _arguments '--config[configuration file]:file:_files' '--hours[duration in hours (1..72)]:hours:' '--json[print as JSON]'
                    ;;
                off)
                    _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
                    ;;
            esac
            ;;
        group)
            local -a subcmds=(
                'secret:generate a new group secret'
                'list:list reusable record groups'
                'show:show details, records and linked zones of a record group'
                'create:create a reusable record group'
                'delete:delete a reusable record group'
                'attach:attach a record group to a primary zone or view'
                'detach:detach a record group from a primary zone or view'
            )
            if (( CURRENT == 3 )); then _describe -t commands 'group subcommand' subcmds; return; fi
            case "$words[3]" in
                secret)
                    _arguments '--json[print as JSON]'
                    ;;
                list)
                    _arguments '--config[configuration file]:file:_files' '--search[filter by name or description]:text:' '--json[print as JSON]'
                    ;;
                show)
                    _arguments '--config[configuration file]:file:_files' '--json[print as JSON]' '*:group:'
                    ;;
                create)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--description[optional description]:text:' \
                        '--disabled[create group in disabled state]' \
                        '--allow-apex-ns[allow apex NS records in this group]' \
                        '--json[print as JSON]' \
                        '*:group:'
                    ;;
                delete)
                    _arguments '--config[configuration file]:file:_files' '--force[detach from all linked zones/views before deleting]' '--json[print as JSON]' '*:group:'
                    ;;
                attach)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--view[named view identifier]:view:' \
                        '--position[0-based priority index]:position:' \
                        '--json[print as JSON]' \
                        '1:group:' '2:zone:'
                    ;;
                detach)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--view[named view identifier]:view:' \
                        '--materialize[copy effective records into zone/view own records]' \
                        '--json[print as JSON]' \
                        '1:group:' '2:zone:'
                    ;;
            esac
            ;;
        query-log)
            local -a subcmds=('on:enable DNS query logging' 'off:disable DNS query logging')
            if (( CURRENT == 3 )); then _describe -t commands 'query-log subcommand' subcmds; return; fi
            case "$words[3]" in
                on)
                    _arguments '--config[configuration file]:file:_files' '--zone[zone name]:zone:' '--hours[duration in hours (1..72)]:hours:' '--json[print as JSON]'
                    ;;
                off)
                    _arguments '--config[configuration file]:file:_files' '--zone[zone name]:zone:' '--json[print as JSON]'
                    ;;
            esac
            ;;
        server)
            local -a subcmds=('remove:remove a server from the group')
            if (( CURRENT == 3 )); then _describe -t commands 'server subcommand' subcmds; return; fi
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
            ;;
        zone)
            local -a subcmds=(
                'import:import DNS records into a zone from BIND or cloud JSON'
                'export:export a zone as a BIND zone file'
                'check:validate a zone or import file offline'
                'mem:estimate memory usage for a zone or file'
                'resync:trigger an immediate refresh/AXFR for a secondary zone'
                'notify:send a manual DNS NOTIFY for a primary or catalog zone'
                'generate:manage dynamic $GENERATE rules (list|add|delete|preview)'
            )
            if (( CURRENT == 3 )); then _describe -t commands 'zone subcommand' subcmds; return; fi
            case "$words[3]" in
                import)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--zone[zone origin name]:zone:' \
                        '--format[input format]:format:(auto bind route53 cloudflare gcp azure technitium)' \
                        '--generate-mode[how BIND $GENERATE directives are imported]:mode:(dynamic expand)' \
                        '--overwrite[replace all non-apex records with imported ones]' \
                        '--dry-run[validate without writing]' \
                        '--json[print as JSON]' \
                        '*:zone file:_files'
                    ;;
                export)
                    _arguments \
                        '--config[configuration file]:file:_files' \
                        '--output[output file path]:file:_files' \
                        '--json[print as JSON]' \
                        '*:zone:'
                    ;;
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
                    _arguments '--config[configuration file]:file:_files' '--timeout[operation timeout]:duration:' '--json[print as JSON]' '*:zone:'
                    ;;
                generate)
                    local -a gencmds=(
                        'list:list own and inherited $GENERATE rules'
                        'add:add or dry-run a dynamic $GENERATE rule'
                        'delete:delete an own $GENERATE rule by ID'
                        'preview:simulate lookup precedence and pairing'
                    )
                    if (( CURRENT == 4 )); then _describe -t commands 'zone generate subcommand' gencmds; return; fi
                    case "$words[4]" in
                        list)
                            _arguments '--config[configuration file]:file:_files' '--view[named view]:view:' '--json[print as JSON]' '*:zone:'
                            ;;
                        add)
                            _arguments \
                                '--config[configuration file]:file:_files' \
                                '--view[named view]:view:' \
                                '--directive[raw BIND $GENERATE directive]:directive:' \
                                '--mode[rule mode]:mode:(range cidr)' \
                                '--start[range start]:n:' '--stop[range stop]:n:' '--step[range step]:n:' \
                                '--lhs[owner template]:lhs:' '--ttl[TTL in seconds]:ttl:' '--type[DNS record type]:type:' '--rhs[rdata template]:rhs:' \
                                '--cidr[CIDR prefix]:cidr:' '--template[hostname template]:template:' '--separator[IP separator]:sep:' \
                                '--priority[rule priority]:n:' '--disabled[create disabled]' '--comment[operator comment]:text:' \
                                '--linked-pair[bidirectional pairing]' '--linked-zone[complementary zone]:zone:' '--linked-view[complementary view]:view:' \
                                '--suppress-paired-override[suppress paired override]' '--override-mode[override mode]:mode:(rrtype owner)' \
                                '--expand-in-xfr[expand in AXFR/IXFR]' '--dry-run[validate without writing]' '--json[print as JSON]' '*:zone:'
                            ;;
                        delete)
                            _arguments '--config[configuration file]:file:_files' '--view[named view]:view:' '--id[rule ID]:id:' '--json[print as JSON]' '1:zone:' '2:rule-id:'
                            ;;
                        preview)
                            _arguments \
                                '--config[configuration file]:file:_files' \
                                '--view[named view]:view:' \
                                '--qname[owner name]:qname:' '--ip[IPv4 or IPv6 address]:ip:' '--type[query RR type]:type:' \
                                '--directive[candidate BIND directive]:directive:' '--mode[candidate mode]:mode:(range cidr)' \
                                '--cidr[candidate CIDR]:cidr:' '--template[candidate template]:template:' \
                                '--linked-pair[candidate linked_pair]' '--linked-zone[candidate linked zone]:zone:' \
                                '--json[print as JSON]' '*:zone:'
                            ;;
                    esac
                    ;;
            esac
            ;;
        serve)
            _arguments '--config[configuration file]:file:_files'
            ;;
        status)
            _arguments '--config[configuration file]:file:_files' '--json[print as JSON]'
            ;;
        healthcheck)
            _arguments '--config[configuration file]:file:_files' '--timeout[answer timeout]:duration:' '--json[print as JSON]'
            ;;
        version)
            _arguments '--json[print as JSON]'
            ;;
    esac
}

compdef _udns_server udns-server
`)
}
