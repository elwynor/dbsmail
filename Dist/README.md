<pre>
                         ____  ____ _____ __  ___      _ __
                        / __ \/ __ ) ___//  |/  /___ _(_) /
                       / / / / __  \__ \/ /|_/ / __ `/ / /
                      / /_/ / /_/ /__/ / /  / / /_/ / / /
                     /_____/_____/____/_/  /_/\__,_/_/_/

                                Version 2.10d
                   By Matt McIntosh, DachshBoard Software
                  Copyright (c) 2026 Elwynor Technologies
</pre>

## WHAT IS DBSMAIL?

 DBSMail is the only FidoNet Technical Network compatible mailer and tosser
 for Worldgroup and The Major BBS. Everything takes place entirely online,
 including all sending and receiving of netmail, echomail, nodelists, etc.

## WHAT DO YOU NEED TO RUN THIS

 You need to be a member of at least one FTN network such as FidoNet,
 RetroNet, etc. This means you would have a node assigned. You can sign up
 using DBSMail for some of these networks that expect you to request a node
 via netmail. Please refer to the FTN network's documentation.

 It's important to find your uplink's address, hostname, port, and session
 password, if any.

## INSTALLATION

 Unzip the DBSMail distribution archive into your BBS folder, making sure to
 allow the folder names inside the archive to be created within your BBS
 folder. Use DBSMAIL-V10.ZIP for The Major BBS V10 and DBSMAIL-WG32.ZIP for
 Worldgroup 3.2.

 Add DBSMail utilities to your menu:

 - DBSMail Edit - SysOp menu - settings and mail control
 - DBSMail NodeView - user-accessible menu - look up systems in nodelists

 Make sure that DBSMail Edit is locked down to SYSOP or MASTER or a key that
 includes only users who can be trusted to manage DBSMail!

 Upon the first start, DBSMail creates its data files (DBS*.DAT) from the
 empty ones in GCVIRDAT, and creates its folders under DBSMAIL\ in your BBS
 folder. Any data files that exist are left as they are.

## SETTING UP MAIL

 Everything is done in the editor (the DachshBoard Edit page). Type HELP SETUP
 there for this walk-through, HELP for the list of commands, and X to leave.

 a) Your address. One entry per network, up to ten:

        SET ZONEN01 1,FidoNet,1:124/7034,N

    The fields are zone, network name, your address, and Y or N: may users use
    their User-ID or alias as their name in netmail. Replace or clear the
    sample entries (SET ZONEN02 NONE clears the second one).

 b) Your origin line:

        SET ORIGIN My Board - telnet my.board.example

 c) Your uplink's password:

        AP 1:124/1 secret

    The same password (its first 8 characters) goes in the header of the
    packets sent to that system.

 d) How to reach the uplink, and whether it may call you:

        HOST 1:124/1 uplink.example 24554
        LISTEN 24554

 e) Echo areas. For each one:

    - in the Forum editor give the forum the echo address
      `DBS:AREANAME 1:124/7034 N`
    - in the DBSMail editor link the area to the uplink:
      `AREA AREANAME 1:124/1`

    Then type RESCAN. LISTAREAS shows the forums that are linked.

 f) Test it:

        POLL 1:124/1
        STATUS
        LOG

 To send netmail through your uplink see HELP AROUTE. For scheduled calls see
 HELP APOLL.

## CALLERS, PORTS, AND FIREWALLS

 DBSMail supports a number of older and modern protocols for exchange.

 BinkP is the most modern. LISTEN 24554 answers BinkP calls. Open TCP port
 24554 in Windows Firewall and forward it in your router if other systems are
 to call you.

 Mailers that call by telnet or modem (EMSI, YooHoo, FTS-0001) are recognised
 on the BBS's own lines. This is on as installed: every caller on the sensed
 channels sees "Checking for mailer" and waits about 20 seconds before the
 logon screen, unless they press X. The channels are set by MAILSG01 (first
 channel, hex) and MAILSN01 (how many). If nothing will call you this way, set
 MAILSN01 to 0 and restart.

 If your BBS folder is on a network drive, Windows Firewall sees the network
 path of the server program, not the drive letter. A rule for the port avoids
 the problem.

## NODELISTS

 DBSMail recognizes both full nodelists and updates (nodediffs) online.

 A nodelist is needed only to look systems up and to get dial or host details
 from it. A system you have entered with HOST needs none.

 Unpack NODELIST.nnn (nnn is the day number) into your BBS folder. As installed
 DBSMail reads zone 1 of it. For all zones:

        SET NODENO01 NODELIST,0

 and restart. The compile is logged in DBSMAIL.LOG. A newer NODELIST.nnn is
 picked up without a restart.

 For a network that sends whole lists instead of nodediffs, give it a slot of
 its own (NAME is the list's file name):

        SET NODENO02 NAME,0
        SET NODEDF02 NONE

 NAME.Znn, NAME.ZIP or NAME.nnn arriving in the protected inbound folder is
 unpacked, moved into place and compiled. Zipped ones are also taken from the
 BBS folder. What it replaces goes to INBOUND\OLDDIFF.

## ARCHIVE FORMATS

 FTN never established standards for archival and more or less saw the use of
 whatever archive formats were popular and common for the time and the
 computer platform (DOS, Atari, Amiga, Mac/Apple, etc.).

 This release of DBSMail attempts to include as many of these as possible to
 allow for the widest compatibility with the FTN networks out there.

 Mail bundles in ZIP, ARC, PAK, ARJ, LHA, ZOO, SQZ, HYP, LIM, DWC, 7z, gzip,
 tar and compress (.Z) form are unpacked. RAR (2.x to 5.x, not RAR 1.x, not
 encrypted or multi-volume) is unpacked on Worldgroup 3.2 and Major BBS V10
 only. Anything that cannot be
 unpacked is kept in DBSMAIL\INBOUND\BADARC and logged.

## UPGRADING AND REMOVING

 From an earlier DBSMail: back up first. Existing DBS*.DAT files are not
 overwritten, but the ZIP does replace DBSMAIL.MSG and the MDF files, so keep a
 copy of your settings. Upgrading a working system has not yet been tested with
 this release.

 To remove: shut the BBS down, delete DBSMAIL.DLL, DBSMAIL.MDF, DBSEDIT.MDF,
 DBSVIEW.MDF, DBSMAIL.MSG, DBSHELP.TXT, the DBS*.DAT files and the two menu
 pages.

## IF SOMETHING GOES WRONG

 Please send us DBSMAIL.LOG from your BBS folder, what you did, and, if the
 server stopped or restarted, GALEXCEP.OUT.

## MODULE HISTORY

 DBSMail was written by Matt McIntosh of DachshBoard Software, and was the
 first and only module of its kind supporting FTN for Major BBS.

 Matt was kind enough to provide his blessing to Elwynor Technologies to take
 over the support and distribution of the module. Elwynor Technologies fixed a
 number of bugs from 2.10c that remained, added modern binkp and additional
 archiver support, moved some offline tools into the online module, and
 released this new version for Worldgroup 3.2 and The Major BBS V10.

## LICENSE

 This project is licensed under the AGPL v3. Please see the LICENSE file for
 more details.

## CONTRIBUTING

 We welcome contributions from the community. By contributing, you agree to the
 terms outlined in the CONTRIBUTING file.

## COMPILATION

 This is a Worldgroup 3.2 / Major BBS v10 module. For Major BBS v10, import
 dbsmail.vcxproj in Visual Studio 2026 and build for Release. For Worldgroup
 3.2 it is compiled with Borland C/C++ 5.0 using build/DBSMAIL.MAK. The test
 programs in the test folder build on a host compiler; see TESTING.md.

## PACKING UP

 The DIST folder holds everything that goes into the ZIPs. `build/package.py`
 adds the built DLL to it and makes DBSMAIL-V10.ZIP and DBSMAIL-WG32.ZIP in the
 same folder; each unzips into a Worldgroup 3.2 or Major BBS V10 installation
 folder and "installs" the module.
