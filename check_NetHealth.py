#!/usr/bin/env python3
# Author:  Gymnasium Stift Keppel, Hilchenbach Germany
# Contact: hartmann (at) stiftkeppel (dot) de

import argparse
import os
import sys
import subprocess
import lib

from config import config
from ezsnmp import Session

__author__ = 'Gymnasium Stift Keppel'
__version__ = '2025-07-16'


def parse_args():
    parser = argparse.ArgumentParser()

    parser.add_argument('-V', '--version',
                        action='version',
                        version='%(prog)s: v{} by {}'.format(__version__, __author__)
                        )

    parser.add_argument(
        '-m', '--mode',
        help='Monitoring Mode',
        dest='MODE',
        required=True
    )

    parser.add_argument(
        '-t', '--type',
        help='Device Type',
        dest='TYPE',
        required=True
    )

    parser.add_argument(
        '--community',
        help='SNMP Version 1 or 2c community string. '
             'Default: %(default)s.',
        default='public',
        dest='COMMUNITY',
    )

    parser.add_argument(
        '-H', '--host',
        help='Device address.',
        dest='HOSTNAME',
        required=True,
    )

    parser.add_argument(
        '-v', '--snmp-version',
        help='SNMP version to use. '
             'Default: %(default)s.',
        dest='SNMP_VERSION',
        choices=['1', '2c', '3'],
        default='2c',
    )

    parser.add_argument(
        '--v3-auth-prot',
        help='SNMP Version 3 authentication protocol.',
        dest='V3_AUTH_PROT',
        choices=['MD5', 'SHA', 'SHA-224', 'SHA-256', 'SHA-384', 'SHA-512'],
    )

    parser.add_argument(
        '--v3-auth-prot-password',
        help='SNMP Version 3 authentication protocol passphrase.',
        dest='V3_AUTH_PROT_PASSWORD',
    )

    parser.add_argument(
        '--v3-level',
        help='SNMP Version 3 security level.',
        dest='V3_LEVEL',
        choices=['noAuthNoPriv', 'authNoPriv', 'authPriv'],
    )

    parser.add_argument(
        '--v3-priv-prot',
        help='SNMP Version 3 privacy protocol.',
        dest='V3_PRIV_PROT',
        choices=['DES', 'AES', 'AES-192', 'AES-256'],
    )

    parser.add_argument(
        '--v3-priv-prot-password',
        help='SNMP Version 3 privacy protocol passphrase.',
        dest='V3_PRIV_PROT_PASSWORD',
    )

    parser.add_argument(
        '--v3-username',
        help='SNMP Version 3 security name.',
        dest='V3_USERNAME',
    )

    parser.add_argument(
        '-w', '--warning',
        help='Numeric warning threshold',
        dest='WARNING'
    )

    parser.add_argument(
        '-c', '--critical',
        help='Numeric critical threshold',
        dest='CRITICAL'
    )

    return parser.parse_args()


def main():
    """The main function. Hier spielt die Musik.
    """
    message = ""
    addMessage = ""
    perfData = {}
    # parse the command line, exit with UNKNOWN if it fails
    try:
        args = parse_args()
    except SystemExit:
        lib.exit_unknown('Missing Parameters')

    if not args.TYPE in config:
        lib.exit_unknown('Unkown Device TYPE. Possible values are: [' + ",".join(config.keys()) + ']')

    if not args.MODE in config[args.TYPE]:
        lib.exit_unknown(
            'Unkown MODE for TYPE ' + args.TYPE + '. Possible values are: [' + ",".join(config[args.TYPE].keys()) + ']')

    match args.MODE:
        case 'upDown':
            if not lib.all_keys_in_config(config, args, ['adminStatusOID', 'operStatusOID', 'ifNameOID', 'ifAliasOID']):
                lib.exit_unknown('Missint keys in device, mode config')

            adminStatusOID = config[args.TYPE][args.MODE]['adminStatusOID']
            operStatusOID = config[args.TYPE][args.MODE]['operStatusOID']
            ifNameOID = config[args.TYPE][args.MODE]['ifNameOID']
            ifAliasOID = config[args.TYPE][args.MODE]['ifAliasOID']

            session = lib.create_snmp_session(args)

            adminStatus = session.bulk_walk(adminStatusOID)
            adminStatus = {item.index: item.value for item in adminStatus}
            operStatus = session.bulk_walk(operStatusOID)
            operStatus = {item.index: item.value for item in operStatus}
            ifName = session.bulk_walk(ifNameOID)
            ifName = {item.index: item.value.strip('"') for item in ifName}
            ifAlias = session.bulk_walk(ifAliasOID)
            ifAlias = {item.index: item.value.strip('"') for item in ifAlias}

            foundAdminDown = 0
            foundDown = 0
            ifCount = 0

            for index, interface in ifName.items():
                perfData[f'{interface}_operStatus'] = operStatus[index]
                perfData[f'{interface}_adminStatus'] = adminStatus[index]
                if "_M1_" in ifAlias[index]:
                    ifCount = ifCount + 1
                    if operStatus[index] == '1' or operStatus[index] == '3':
                        addMessage += f'[OK] {interface} ({ifAlias[index].removesuffix(' _M1_')}) is up.\n'
                    else:
                        if adminStatus[index] == '1' or adminStatus[index] == '3':
                            addMessage += f'[CRITICAL] {interface} ({ifAlias[index].removesuffix(' _M1_')}) is down (administratively up).\n'
                            foundDown = foundDown + 1
                        else:
                            addMessage += f'[WARNING] {interface} ({ifAlias[index].removesuffix(' _M1_')})  is administratively down.\n'
                            foundAdminDown = foundAdminDown + 1

            message += f'{ifCount} important interfaces found.'
            if foundDown == 0:
                if foundAdminDown > 0:
                    ins = ''
                    if foundAdminDown > 1:
                        ins = 'are'
                    else:
                        ins = 'is'
                    message += f' {foundAdminDown} {ins} administratively down.'
                    if not len(addMessage) == 0:
                        message += '\n\n' + addMessage
                    lib.exit_warning(message, perfData)
                else:
                    message += ' All are up.'
                    if not len(addMessage) == 0:
                        message += '\n\n' + addMessage
                    lib.exit_ok(message, perfData)
            else:
                ins = ''
                if foundDown > 1:
                    ins = 'are'
                else:
                    ins = 'is'
                message += f'{foundDown} {ins} down.'
                if not len(addMessage) == 0:
                    message += '\n\n' + addMessage
                lib.exit_critical(message, perfData)

        case 'sys':
            foundWarningValue = False
            foundCriticalValue = False
            session = lib.create_snmp_session(args)

            if lib.all_keys_in_config(config, args, ['cpuUsageOID']):
                cpuUsageOID = config[args.TYPE][args.MODE]['cpuUsageOID']
                cpuUsage = session.get(cpuUsageOID)

                for item in cpuUsage:
                    intValue = int(item.value)
                    perfData[f'cpuUsage'] = intValue
                    if intValue < 70:
                        addMessage += "[OK]"
                    elif intValue < 90:
                        addMessage += "[WARNING]"
                        foundWarningValue |= True
                    else:
                        addMessage += "[CRITICAL]"
                        foundCriticalValue |= True
                    addMessage += f" CPU Usage is at {intValue}% \n"

            if lib.all_keys_in_config(config, args, ['memoryUsageOID']):
                memoryUsageOID = config[args.TYPE][args.MODE]['memoryUsageOID']
                memoryUsage = session.get(memoryUsageOID)

                for item in memoryUsage:
                    intValue = int(item.value)
                    perfData[f'memoryUsage'] = intValue
                    if intValue < 70:
                        addMessage += "[OK]"
                    elif intValue < 90:
                        addMessage += "[WARNING]"
                        foundWarningValue |= True
                    else:
                        addMessage += "[CRITICAL]"
                        foundCriticalValue |= True
                    addMessage += f" Memory Usage is at {intValue}% \n"

            if lib.all_keys_in_config(config, args, ['temperatureCelsiusOID']):
                temperatureCelsiusOID = config[args.TYPE][args.MODE]['temperatureCelsiusOID']
                temperatureCelsius = session.get(temperatureCelsiusOID)

                for item in temperatureCelsius:
                    intValue = int(item.value)
                    perfData[f'temperatureCelsius'] = intValue
                    addMessage += "[OK]"
                    addMessage += f" temperature is at {intValue}°C\n"

            if foundCriticalValue:
                message += f"System is critcally not ok."
                if not len(addMessage) == 0:
                    message += '\n\n' + addMessage
                lib.exit_critical(message, perfData)
            if foundWarningValue:
                message += f"System is not ok."
                if not len(addMessage) == 0:
                    message += '\n\n' + addMessage
                lib.exit_warning(message, perfData)
            message += f"System is ok."
            if not len(addMessage) == 0:
                message += '\n\n' + addMessage
            lib.exit_ok(message, perfData)

        case 'poe':
            if not lib.all_keys_in_config(config, args, ['nominalPowerOID', 'measuredPowerOID', 'ifPOEStatusOID', 'ifNameOID', 'ifAliasOID']):
                lib.exit_unknown('Missint keys in device, mode config')

            session = lib.create_snmp_session(args)

            nominalPower = session.get(config[args.TYPE][args.MODE]['nominalPowerOID'])
            measuredPower = session.get(config[args.TYPE][args.MODE]['measuredPowerOID'])

            for item in nominalPower:
                perfData[f'nominalPower'] = item.value
                nominalPower = int(item.value)

            for item in measuredPower:
                perfData[f'measuredPower'] = item.value
                measuredPower = int(item.value)

            percentage = round((measuredPower/nominalPower)*100, 2)

            ifPOEStatusOID = config[args.TYPE][args.MODE]['ifPOEStatusOID']
            ifNameOID = config[args.TYPE][args.MODE]['ifNameOID']
            ifAliasOID = config[args.TYPE][args.MODE]['ifAliasOID']               

            ifPOEStatus = {item.index: item.value for item in session.bulk_walk(ifPOEStatusOID)}
            ifName = {item.index: item.value.strip('"') for item in session.bulk_walk(ifNameOID)}
            ifAlias = {item.index: item.value.strip('"') for item in session.bulk_walk(ifAliasOID)}

            ifCountMonitored = 0
            ifCountDelivering = 0
            ifCountFault = 0
            ifCountWarning = 0

            for index, interface in ifName.items():
                if index in ifPOEStatus.keys():
                    perfData[f'{interface}_POEStatus'] = ifPOEStatus[index]
                    print(f'{interface}_POEStatus is {ifPOEStatus[index]}')
                    if ifPOEStatus[index] == '3':
                        ifCountDelivering = ifCountDelivering + 1
                    if "_P1_" in ifAlias[index]:
                        ifCountMonitored = ifCountMonitored + 1
                        if ifPOEStatus[index] == '3':
                            addMessage += f'[OK] {interface} ({ifAlias[index].removesuffix(' _P1_')}) is delivering power.\n'
                        elif ifPOEStatus[index] == '5' or ifPOEStatus[index] == '6':
                                addMessage += f'[CRITICAL] {interface} ({ifAlias[index].removesuffix(' _P1_')}) detected poe fault.\n'
                                ifCountFault = ifCountFault + 1
                        elif ifPOEStatus[index] == '1':
                                addMessage += f'[WARNING] {interface} ({ifAlias[index].removesuffix(' _P1_')}) poe is disabled.\n'
                                ifCountWarning = ifCountWarning + 1
                        elif ifPOEStatus[index] == '2':
                                addMessage += f'[WARNING] {interface} ({ifAlias[index].removesuffix(' _P1_')}) poe is searching.\n'
                                ifCountWarning = ifCountWarning + 1

            message += f' POE is using {measuredPower} W of {nominalPower} W ({percentage}%).'

            if ifCountMonitored > 0:
                message += f' {ifCountMonitored} important interfaces found.'

            if ifCountFault == 0:
                if ifCountWarning > 0:
                    ins = ''
                    if ifCountWarning > 1:
                        ins = 'are'
                    else:
                        ins = 'is'
                    message += f' {ifCountWarning} {ins} are disabled or searching'
                    if not len(addMessage) == 0:
                        message += '\n\n' + addMessage

                    if percentage < 90:
                        lib.exit_warning(message, perfData)
                    else:
                        lib.exit_critical(message, perfData)
                else:
                    if ifCountMonitored > 0:
                        message += ' All delivering power.'
                    if not len(addMessage) == 0:
                        message += '\n\n' + addMessage
                    
                    if percentage < 70:
                        lib.exit_ok(message, perfData)
                    elif percentage < 90:    
                        lib.exit_warning(message, perfData)
                    else:
                        lib.exit_critical(message, perfData)
            else:
                ins = ''
                if ifCountFault > 1:
                    ins = 'are'
                else:
                    ins = 'is'
                message += f'{ifCountFault} {ins} are at fault.'
                if not len(addMessage) == 0:
                    message += '\n\n' + addMessage
                lib.exit_critical(message, perfData)


        case _:
            lib.exit_unknown('How did we get here?')


main()
