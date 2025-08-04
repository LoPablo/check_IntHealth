from ezsnmp import Session

def get_perf_string(d: dict) -> str:
    return " ".join([f"{k}={v}" for k, v in d.items()])


def all_keys_in_config(config: dict,args, keys) -> bool:
    if all(k in config.get(args.TYPE, {}).get(args.MODE, {}) for k in keys):
        return True
    return False

def create_snmp_session(args):
    session = None

    if args.SNMP_VERSION in ['1', '2c']:
        session = Session(
            hostname=args.HOSTNAME,
            version = args.SNMP_VERSION,
            community = "public"
        )
    else:
        session = Session(
            hostname=args.HOSTNAME,
            version="3",
            security_username=args.V3_USERNAME,
            security_level=args.V3_LEVEL,
            auth_protocol=args.V3_AUTH_PROT,
            auth_passphrase=args.V3_AUTH_PROT_PASSWORD,
            privacy_protocol=args.V3_PRIV_PROT,
            privacy_passphrase=args.V3_PRIV_PROT_PASSWORD
        )
    return session

def handle_exception(e: Exception):
    exit_unknown(f"{type(e).__name__}: {e}")


def exit_ok(msg, perf=None):
    if perf:
        print(f"OK: {msg} | {get_perf_string(perf)}")
    else:
        print(f"OK: {msg}")
    exit(0)


def exit_warning(msg, perf=None):
    if perf:
        print(f"WARNING: {msg} | {get_perf_string(perf)}")
    else:
        print(f"WARNING: {msg}")
    exit(1)


def exit_critical(msg, perf=None):
    if perf:
        print(f"CRITICAL: {msg} | {get_perf_string(perf)}")
    else:
        print(f"CRITICAL: {msg}")
    exit(2)


def exit_unknown(msg, perf=None):
    if perf:
        print(f"{msg} | {get_perf_string(perf)}")
    else:
        print(msg)
    exit(3)