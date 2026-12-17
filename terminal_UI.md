# guard - what the terminal shows

The exact text guard 1.9 prints, for every command. Made by running each command for real
on test folders (`src\make-terminal-ui.ps1`, run as administrator); run it again after a change.

- Folder names, file names, dates and counts are from the test folders: yours will differ.
- `guard> <command>` is what you type. A line ending in `> <text>` is a question and the answer typed.
- Choices (yes / no, picking files) are arrow-key menus on screen: Up/Down, Enter. Here they show in their typed form (`type 1 or 2 then Enter >`).
- Colors are not shown: green = done, red = refused or failed, yellow = a warning, gray = a hint.
- After every command guard prints the status block of the current folder again (see "The status block").

## Starting guard

### `guard` in Command Prompt or PowerShell
```text
Requesting Admin Access...
guard is open in its own window: only programs with admin rights can type into it.
this terminal waits until you close guard.
```

Windows asks for administrator (Yes). guard then opens in a window of its own:

### The start screen (nothing protected yet)
```text
Admin Access Granted Successfully.

-------------------- Guard ---------------------

init                      protect the folder the terminal is in
init <path>               protect the folder at <path>
folders                   show all protected folders
use <n>                   switch to folder <n>
check                     check this PC's safety settings
security vault on         encrypt all folders (PIN)
security vault off        decrypt all folders (PIN)
help <command>            explain <command>
help all                  explain all commands
cls                       clear the screen
update                    install the newest guard
uninstall                 uninstall guard
exit                      exit guard

------------ All protected folders -------------

edit all                  unlock all folders
resume all                lock all folders again
skip all <pattern>        never lock <pattern> files, in all folders
unprotect all             unprotect all folders

------------------ This folder -----------------

Note: These commands apply to the selected folder.
      Tip: type folders, then use <n>

list                      show everything in this folder
edit                      unlock this folder
edit <name>               unlock only these files or folders
resume                    lock this folder again
delete <name>             delete these files or folders
delete all                delete everything in this folder
move <name>               copy or cut these files or folders
move all                  copy or cut everything in this folder
move folder               move this folder somewhere else
skip                      show never-locked files
skip <pattern>            never lock <pattern> files
skip remove <pattern>     lock <pattern> files again
unprotect                 unprotect this folder

---------- Access to specific program ----------

- To open vaulted folder
guard> app "C:\Program Files\MyApp\MyApp.exe"

______________________________________________________________________________________

folder    none yet
guard     running              nothing to protect

______________________________________________________________________________________

version   guard 1.9
vault     Security Vault off
selected  none
next      init / init <path>
```

### `guard -v` / `guard --version`
```text
guard 1.9
```

## Guard

### `init C:\Users\ojhas\guard-ui-demo\Photos`
The first folder: the Security Vault is on by default, so guard asks for a PIN right away (shown: just Enter = not now).

```text
 guard> init C:\Users\ojhas\guard-ui-demo\Photos

  Photos  ·  C:\Users\ojhas\guard-ui-demo\Photos  ·  4 files  ·  12 B
  (Ctrl+C while locking undoes it)

  owner     folder + 4 files          now owned by SYSTEM                      ok
  locking   folder                    can't be deleted or renamed              ok
  locking   folder above (guard-ui-demo) can't delete inside using the folder key ok
  locking   4 files                   can't be deleted                         ok
  memory    _guard.json written and locked                                     ok

  Folder is Protected Successfully.
  path        C:\Users\ojhas\guard-ui-demo\Photos
  locked      4 of 4 files

  Security Vault is on by default.

  Security Vault: every file in your protected folders gets sealed. only your PIN opens one.

  choose the guard PIN. unlocking a file asks for it.
  at least 8 characters; longer is safer (an administrator could reset the chip's count
  of wrong tries and guess for a long time). nobody, guard included, can show it to you again.
  new PIN (just Enter = not now): ********
  no PIN: Security Vault stays Off. type  security vault on  any time.
```

### `init C:\Users\ojhas\guard-ui-demo\Docs`
```text
 guard> init C:\Users\ojhas\guard-ui-demo\Docs

  Docs  ·  C:\Users\ojhas\guard-ui-demo\Docs  ·  2 files  ·  6 B
  (Ctrl+C while locking undoes it)

  owner     folder + 2 files          now owned by SYSTEM                      ok
  locking   folder                    can't be deleted or renamed              ok
  locking   folder above (guard-ui-demo) can't delete inside using the folder key ok
  locking   2 files                   can't be deleted                         ok
  memory    _guard.json written and locked  ·  updated in 1 other folder       ok

  Folder is Protected Successfully.
  path        C:\Users\ojhas\guard-ui-demo\Docs
  locked      2 of 2 files  ·  switched to this folder
```

### `init C:\Users\ojhas\guard-ui-demo\Photos`
Already protected:

```text
 guard> init C:\Users\ojhas\guard-ui-demo\Photos
  already protected  ·  it is folder 1  ·  type  use 1
```

### `init C:\Users\ojhas\guard-ui-demo\NotThere`
A folder that does not exist:

```text
 guard> init C:\Users\ojhas\guard-ui-demo\NotThere
  not found: C:\Users\ojhas\guard-ui-demo\NotThere
```

### `folders`
```text
 guard> folders

   1  Photos          C:\Users\ojhas\guard-ui-demo\Photos      4 files    LOCKED
 * 2  Docs            C:\Users\ojhas\guard-ui-demo\Docs        2 files    LOCKED
  type  use <n>  to switch
```

### `use 2`
```text
 guard> use 2
  switched
```

### `use 9`
A number that is not in the list:

```text
 guard> use 9
  no folder 9  ·  type  folders  to see the numbers
```

### `use 1`
```text
 guard> use 1
  switched
```

### The status block (after every command, current folder; all folders at start and after cls)
```text
______________________________________________________________________________________

path      C:\Users\ojhas\guard-ui-demo\Photos
folder    Photos               1 of 2  ·  current
files     4                    newest  day1.jpg  00:29 today
lock      LOCKED               owner SYSTEM  ·  folder + folder above + 4 files
guard     running              last full check 00:29

--------------------------------------------------------------------------------

path      C:\Users\ojhas\guard-ui-demo\Docs
folder    Docs                 2 of 2
files     2                    newest  tax-2026.xlsx  00:29 today
lock      LOCKED               owner SYSTEM  ·  folder + folder above + 2 files
guard     running              last full check 00:29

______________________________________________________________________________________

version   guard 1.9
vault     Security Vault off
selected  Photos  ·  1 of 2
```

### `check`
```text
 guard> check

  PC check - settings guard can't protect by itself

  fix   account     ojhas is an administrator
                    programs you run (an AI agent too) can get admin rights through known tricks, with no prompt. guard only stops programs WITHOUT admin rights.
                    type  check account
  ok    uac         asks on the dimmed screen, passwords asked there
  fix   passwords   a password box can be faked
                    any program can draw a box that looks like Windows asking for your password. Ctrl+Alt+Del first means the box is really Windows.
                    check fix
  fix   clipboard   history is kept (Win+V)
                    every password you copy stays in the history, where any program can read it. (copy and paste keep working.)
                    check fix
  fix   hibernate   on (also Fast Startup)
                    hibernating writes everything open, secrets too, into a file on C:. (normal sleep and shut down keep working.)
                    check fix
  fix   pagefile    kept after shut down
                    Windows parks memory in a file on C:; what was open can stay readable there. (shut down takes a little longer.)
                    check fix
  ok    crash files small only
  ok    defender    on, tamper protection on
  fix   samples     suspicious files are sent to Microsoft by itself
                    a file of yours could be uploaded without a question.
                    check fix
  ok    updates     last update 17 Dec 2026  (1 days ago)
  ok    core        memory integrity on, sign-in protection on
  info  startup     no startup PIN (your choice). someone with this PC alone for a while could change Windows
                    and plant spyware. keep the PC where others can't get at it; guard vaults stay locked either way.

  6 to fix.  check fix  fixes 5 of them.
```

### `check fix`
Answered no here (nothing changed):

```text
 guard> check fix

  guard will change these Windows settings for everyone on this PC:
    passwords   any program can draw a box that looks like Windows asking for your password. Ctrl+Alt+Del first means the box is really Windows.
    clipboard   every password you copy stays in the history, where any program can read it. (copy and paste keep working.)
    hibernate   hibernating writes everything open, secrets too, into a file on C:. (normal sleep and shut down keep working.)
    pagefile    Windows parks memory in a file on C:; what was open can stay readable there. (shut down takes a little longer.)
    samples     a file of yours could be uploaded without a question.
  each one can be turned back in Windows settings later.
  type YES to change them > no
  cancelled. nothing was changed.
```

### `check account`
Here with a name that is not allowed (nothing changed):

```text
 guard> check account

  ojhas is an administrator. any program you run, an AI agent too, can get admin rights
  through known tricks, with no prompt at all. then guard's locks don't stop it.

  the fix: a second account only for admin work.
    1  guard makes that admin account now: you choose its name and password
    2  guard checks the password works
    3  ojhas stops being an administrator (from your next sign-in)
  you keep using ojhas every day. when something needs admin rights (guard too),
  Windows asks for the admin account's password.
  write that password on paper. without it nobody can make admin changes on this PC.

  name for the admin account (Enter = PC-Admin) > x!
  not a usable account name. nothing was changed.
```

### `help`
```text
 guard> help

  -------------------- Guard ---------------------

  init                    protect the folder the terminal is in · no question asked · locks folder, folder above, every file
  init <path>             protect the folder at <path> · same as init
  folders                 show all protected folders · numbered · * marks the selected one
  use <n>                 switch to folder <n> · n comes from folders
  check                   check this PC's safety settings · check fix · check account
  security vault on       encrypt all folders (PIN) · nobody reads a file without your PIN · right-click, Unlock with guard
  security vault off      decrypt all folders (PIN) · still protected from deleting
  help <command>          explain <command>
  help all                explain all commands
  cls                     clear the screen · shows this table and every folder's status again
  update                  install the newest guard from GitHub · protected folders untouched
  uninstall               uninstall guard from this PC · unlocks everything, removes the background guard · files stay on the disk
  exit                    exit guard · protection keeps running in the background

  ------------ All protected folders -------------

  edit all                unlock all folders · locks again at next logon or with resume all
  resume all              lock all folders again now
  skip all <pattern>      never lock <pattern> files, in all folders
  unprotect all           unprotect all folders · type YES · files stay on the disk

  ------------------ This folder -----------------

  Note: These commands apply to the selected folder.
        Tip: type folders, then use <n>

  list                    show everything in this folder · newest first, with date and size
  edit                    unlock this folder · opens it in Explorer · locks again at next logon or with resume
  edit <name>             unlock only these files or folders · same picking as delete · the rest stays locked
  resume                  lock this folder again now · also happens by itself at every logon
  delete <name>           delete these files or folders · matches by part of the name · picker if many · always asks first
  delete all              delete everything in this folder · type YES
  move <name>             copy or cut these files or folders · same picking as delete · asks where to
  move all                copy or cut everything in this folder · type YES
  move folder             move this folder somewhere else · stays protected there
  skip                    show never-locked files · they can always be deleted (temp files)
  skip <pattern>          never lock <pattern> files · e.g. skip *.bak
  skip remove <pattern>   lock <pattern> files again · built-in ones can't be removed
  app <program.exe>       only <program.exe> can open this folder · from its shortcut · you and AI agents: access denied
  app off                 give this folder back to you · the hidden account and the shortcut are removed
  unprotect               unprotect this folder · files stay on the disk, just not protected
```

### `help init`
```text
 guard> help init

  init
  Protects a folder: SYSTEM becomes the owner, the folder can't be deleted or
  renamed, the folder above can't delete it, and every file inside can't be
  deleted. New files are locked as soon as they finish saving. No question is
  asked. If the folder holds guard memory from an earlier install, guard offers
  to protect every folder that memory lists.
```

### `help all`
```text
 guard> help all

  folders
  list protected folders with their numbers · * marks the current one

  use
  make folder number n the current one · numbers come from folders

  init
  Protects a folder: SYSTEM becomes the owner, the folder can't be deleted or
  renamed, the folder above can't delete it, and every file inside can't be
  deleted. New files are locked as soon as they finish saving. No question is
  asked. If the folder holds guard memory from an earlier install, guard offers
  to protect every folder that memory lists.

  update
  Checks GitHub for a newer guard. If there is one, installs it in place: the
  program files and the background guard are replaced, protected folders and
  their locks are not touched. guard closes after the update; type  guard  again.

  check
  Shows the Windows settings guard can't protect by itself: ok, or what to fix
  and why. check fix  changes every one guard can (clipboard history, password
  box after Ctrl+Alt+Del, hibernate, pagefile, crash files, admin prompt,
  Defender samples) after you type YES. check account  makes a second account
  for admin work and then makes your daily account a standard one, so programs
  you run can't get admin rights. Nothing about startup or booting.

  security
  security vault on  asks for the PIN (the first time you choose it and get a
  recovery code for paper), then seals every protected folder: each file is
  encrypted into a place only guard can reach, and an empty placeholder with the
  same name stays, with a blue shield badge. Nobody, AI agents and administrators
  included, can read a sealed file without the PIN. To use one: right-click it,
  Unlock with guard, Yes, PIN. Only that file (or folder) is real again; every change
  is sealed within 5 seconds, and it locks again by itself 15 minutes after you
  opened it, once no program uses it, and at every sign-in. New files in a protected
  folder are sealed by themselves; init seals a new folder before it says Protected.
  security vault off  (PIN) brings every file back,
  still protected from deleting. At the PIN question,  recovery  uses the code.

  cls
  clear the screen and show the command table and every folder's status again

  help
  help <command> explains one command · help all explains every command

  uninstall
  Removes guard from this PC after you type  YES. Every folder is unlocked and
  given back to you, the background guard and its task are removed, the guard
  program folder is deleted. The hidden _guard.json in each folder stays: it is
  the memory, so a future install can restore everything. Files are never deleted.

  exit
  close the guard window · protection keeps running in the background

  list
  show files in the current folder, newest first, with date and size · list all = every folder

  delete
  The only way to delete inside a protected folder without unlocking it.
  delete amazon  finds every file and folder with "amazon" in its name. One
  match: asks yes or no. Many: shows a numbered list, type the numbers. A folder
  goes with everything in it. delete all  empties the folder (the folder itself
  stays protected) and needs  YES  typed. Nothing goes to the
  Recycle Bin. If something can't be deleted (open in another program), guard
  says FAIL and it stays protected.

  move
  move <name>  picks files or folders the same way as delete, asks for a
  destination outside the protected folder, then cut or copy. What arrives there
  is a normal item you own; with copy, the original stays protected here.
  move folder  moves the protected folder itself to a new path and keeps it
  protected there.

  edit
  Removes the lock from the folder, the folder above and every file, and opens
  the folder in Explorer. Save from Word, Excel, Photoshop, rename, delete, all
  work. The background guard stops
  locking new files there. Type  resume  to lock again. If you forget, the next
  logon locks everything by itself. While unlocked, AI agents can delete in that
  folder too.

  edit <name> unlocks only what you pick: files or subfolders whose name has
  <name> in it (a picker when there are several, like delete). The folder, the
  folder above and everything else stay locked. Same  resume  and same logon rule.

  resume
  Locks the folder, the folder above and every file again right now, and the
  background guard goes back to locking every new file the moment it is saved.
  resume all does it for every protected folder.

  unprotect
  Stops protecting the current folder, after one yes / no question. The lock
  comes off, you become the owner again, normal permissions come back, and its
  _guard.json is deleted. Files are not touched. unprotect all does every folder
  and needs  YES. (remove still works, the old name.)

  skip
  Files matching a skip pattern are never locked and can always be deleted.
  Built in: temp files, Office lock files (~$*), Chrome downloads in progress.
  skip *.bak  adds one. skip remove *.bak  takes it out. skip all *.bak  adds it
  to every protected folder.

  app
  app <program.exe>  makes the current folder app-only. guard makes a hidden account
  for it (one per folder, nobody signs in with it) and only that account can open the
  folder: you, Explorer and every program you run, AI agents too, get "access denied".
  A shortcut on your Desktop and in Start opens the program: Windows asks Yes, then
  guard starts it as the hidden account, so it reads and saves in the folder normally.
  The program may also use your Desktop, Documents, Downloads, Pictures, Music and
  Videos, like you; guard's delete lock covers it in every protected folder too.
  Security Vault on: the folder stays sealed. The shortcut asks Yes, then your PIN; the
  files open in a working copy in C:\Users\guard-app-...\_guard, every save goes
  into the vault (guard does it), and when the program closes it is all sealed again.
  Right-click Unlock does not work on this folder: only the program opens it.
  Whatever that program starts (plugins, its file dialog) can read the folder too, and
  so can an administrator. A program that runs only one copy must be closed first.
  app  shows it  ·  app open  opens it now  ·  app off  gives the folder back to you.
```

### `cls`
The screen is cleared first; then the start table (and every folder's status block):

```text
 guard> cls
-------------------- Guard ---------------------

init                      protect the folder the terminal is in
init <path>               protect the folder at <path>
folders                   show all protected folders
use <n>                   switch to folder <n>
check                     check this PC's safety settings
security vault on         encrypt all folders (PIN)
security vault off        decrypt all folders (PIN)
help <command>            explain <command>
help all                  explain all commands
cls                       clear the screen
update                    install the newest guard
uninstall                 uninstall guard
exit                      exit guard

------------ All protected folders -------------

edit all                  unlock all folders
resume all                lock all folders again
skip all <pattern>        never lock <pattern> files, in all folders
unprotect all             unprotect all folders

------------------ This folder -----------------

Note: These commands apply to the selected folder.
      Tip: type folders, then use <n>

list                      show everything in this folder
edit                      unlock this folder
edit <name>               unlock only these files or folders
resume                    lock this folder again
delete <name>             delete these files or folders
delete all                delete everything in this folder
move <name>               copy or cut these files or folders
move all                  copy or cut everything in this folder
move folder               move this folder somewhere else
skip                      show never-locked files
skip <pattern>            never lock <pattern> files
skip remove <pattern>     lock <pattern> files again
unprotect                 unprotect this folder

---------- Access to specific program ----------

- To open vaulted folder
guard> app "C:\Program Files\MyApp\MyApp.exe"
```

### `update`
When this PC already has the newest version (when there is a newer one, it downloads, checks the signature and installs it, then guard closes: type guard again):

```text
 guard> update
  you have the newest version (1.9)
```

### `uninstall`
Cancelled here (with YES it unlocks every folder and removes guard):

```text
 guard> uninstall

  This removes guard from this PC. Protected folders: 2, files: 6. Nothing is deleted.
  type YES to continue, anything else to cancel > no
  cancelled
```

### `xyz`
An unknown command:

```text
 guard> xyz
  unknown command "xyz"
```

### `delte`
A typo:

```text
 guard> delte
  unknown command "delte"  ·  did you mean  delete ?
```

### `exit`
```text
 guard> exit
  background guard keeps running. type  guard  to come back.
```

## All protected folders

### `edit all`
```text
 guard> edit all

  Photos  ·  C:\Users\ojhas\guard-ui-demo\Photos  ·  4 files

  unlocked  folder + folder above + 4 files                                    ok
  opened    in Explorer                                                        ok

  Docs  ·  C:\Users\ojhas\guard-ui-demo\Docs  ·  2 files

  unlocked  folder + folder above + 2 files                                    ok
  opened    in Explorer                                                        ok
  edit, save, rename, delete freely. locks again at next logon, or type  resume
```

### `resume all`
```text
 guard> resume all

  Photos
  full check   4 files found
  locked       folder + folder above + 4 files                                 ok
  Docs
  full check   2 files found
  locked       folder + folder above + 2 files                                 ok
  started   background guard                                                   ok
```

### `skip all *.tmp`
```text
 guard> skip all *.tmp
  added     *.tmp  to all 2 folders                                            ok
```

### `unprotect all`
Cancelled here:

```text
 guard> unprotect all

  This stops protecting 2 folders. Nothing is deleted.
  type YES to continue, anything else to cancel > no
  cancelled
```

## This folder

### `list`
```text
 guard> list

  4 files, 1 folder, newest first
    1  trip\day1.jpg                2026-12-18 00:29       3 B
    2  trip                         2026-12-18 00:29    folder
    3  old.bak                      2026-12-18 00:29       3 B
    4  family.png                   2026-12-18 00:29       3 B
    5  beach.jpg                    2026-12-18 00:29       3 B
```

### `list all`
```text
 guard> list all

  Photos         C:\Users\ojhas\guard-ui-demo\Photos   4 files, 1 folder
    1  trip\day1.jpg                2026-12-18 00:29       3 B
    2  trip                         2026-12-18 00:29    folder
    3  old.bak                      2026-12-18 00:29       3 B
    4  family.png                   2026-12-18 00:29       3 B
    5  beach.jpg                    2026-12-18 00:29       3 B

  Docs           C:\Users\ojhas\guard-ui-demo\Docs   2 files
    1  tax-2026.xlsx                2026-12-18 00:29       3 B
    2  invoice.pdf                  2026-12-18 00:29       3 B
```

### `edit`
```text
 guard> edit

  Photos  ·  C:\Users\ojhas\guard-ui-demo\Photos  ·  4 files

  unlocked  folder + folder above + 4 files                                    ok
  opened    in Explorer                                                        ok
  edit, save, rename, delete freely. locks again at next logon, or type  resume
```

### `resume`
```text
 guard> resume

  full check   4 files found
  locked       folder + folder above + 4 files                                 ok
  started   background guard                                                   ok
```

### `edit beach`
```text
 guard> edit beach

  beach.jpg                    2026-12-18 00:29       3 B   C:\Users\ojhas\guard-ui-demo\Photos

  unlocked  beach.jpg                                                          ok
  only these: edit, rename, delete freely. the folder and everything else stay locked.
  they lock again at next logon, or type  resume
```

### `resume`
```text
 guard> resume

  full check   4 files found
  locked       folder + folder above + 4 files                                 ok
  started   background guard                                                   ok
```

### `edit zzz`
Nothing matches:

```text
 guard> edit zzz
  no file or folder matches "zzz"  ·  nothing was unlocked  ·  type  list  to see names
```

### `skip`
```text
 guard> skip

  skip list for Photos  (never locked, can always be deleted)
    built-in   ~$*  *.tmp  *.temp  *.crdownload  *.part  Thumbs.db  desktop.ini
    yours      *.tmp
  skip <pattern>  add  ·  skip all <pattern>  every folder  ·  skip remove <pattern>  take out
```

### `skip *.bak`
```text
 guard> skip *.bak

  added     *.bak  to Photos                                                   ok
  unlocked  1 files that match                                                 ok
```

### `skip remove *.bak`
```text
 guard> skip remove *.bak
  removed   *.bak  from Photos  ·  1 matching files lock at the next full check ok
```

### `delete family`
```text
 guard> delete family

  family.png                   2026-12-18 00:29       3 B   C:\Users\ojhas\guard-ui-demo\Photos

  Delete this file?
  > 1  yes
    2  no
  type 1 or 2 then Enter > 1

  unlocked  family.png                                                         ok
  deleted   family.png                                                         ok
  3 files still locked
```

### `delete all`
Cancelled here:

```text
 guard> delete all

  This empties the folder: 3 files, 9 B.
  type YES to continue, anything else to cancel > no
  cancelled
```

### `move beach`
```text
 guard> move beach

  beach.jpg                    2026-12-18 00:29       3 B   C:\Users\ojhas\guard-ui-demo\Photos

  Where to?
  type a folder path then Enter > C:\Users\ojhas\guard-ui-demo\Backup

  Cut or copy?
  > 1  cut
    2  copy
  type 1 or 2 then Enter > 1

  unlocked  beach.jpg                                                          ok
  moved     C:\Users\ojhas\guard-ui-demo\Backup\beach.jpg                      ok
  2 files still locked
```

### `move all`
Cancelled here (Enter without a path):

```text
 guard> move all

  Where to?
  type a folder path then Enter >
  cancelled
```

### `move folder`
Cancelled here (Enter without a path):

```text
 guard> move folder

  Photos  ·  C:\Users\ojhas\guard-ui-demo\Photos  ·  2 files

  Where to?
  type a folder path then Enter (Tab completes) >
  cancelled
```

### `app "C:\Users\ojhas\guard-ui-demo\MyApp_1.0_x64-setup.exe"`
An installer instead of the program:

```text
 guard> app "C:\Users\ojhas\guard-ui-demo\MyApp_1.0_x64-setup.exe"
  MyApp_1.0_x64-setup.exe looks like an installer, not the program itself.
  install it first, then give the installed .exe, e.g.  app "C:\Program Files\<name>\<name>.exe"
  (right-click its Start menu entry > Open file location shows where it is)
```

### `app C:\WINDOWS\system32\WindowsPowerShell\v1.0\powershell.exe`
Only this program may open the folder (here: PowerShell):

```text
 guard> app C:\WINDOWS\system32\WindowsPowerShell\v1.0\powershell.exe

  Photos  ·  only powershell.exe will open it
  account   guard-app-151a9c          hidden, nobody signs in with it          ok
  access    only guard-app-151a9c     you, Explorer, AI agents: access denied  ok
  your folders Desktop, Documents, Downloads, Pictures, Music, Videos the program may use them, like you ok
  shortcut  Windows PowerShell 5.1 - Photos (guard) <guard data>\links ok

  Folder is App-only: only powershell.exe opened from its shortcut can open it.
  the shortcut asks Windows' Yes. click Yes only when you opened it yourself.
```

### `app`
```text
 guard> app

  Photos is app-only:  only C:\WINDOWS\system32\WindowsPowerShell\v1.0\powershell.exe can open it, started from its shortcut
  account     guard-app-151a9c  (hidden, nobody signs in with it)
  app open  opens it now  ·  app off  gives the folder back to you
```

### `folders`
```text
 guard> folders

 * 1  Photos          C:\Users\ojhas\guard-ui-demo\Photos      2 files    LOCKED  ·  only powershell.exe
   2  Docs            C:\Users\ojhas\guard-ui-demo\Docs        2 files    LOCKED
  type  use <n>  to switch
```

### `app off`
```text
 guard> app off
  access    you                       read and write again, still protected from deleting ok
  removed   the hidden account and the shortcut                                ok

  Folder is not App-only any more.
```

### `unprotect`
Cancelled here:

```text
 guard> unprotect

  Photos  ·  C:\Users\ojhas\guard-ui-demo\Photos  ·  2 files  ·  files stay, nothing is deleted

  Stop protecting this folder?
  > 1  yes
    2  no
  type 1 or 2 then Enter > no
  cancelled
```

## Security Vault

### `security vault on`
```text
 guard> security vault on

  Security Vault: every file in your protected folders gets sealed. only your PIN opens one.

  choose the guard PIN. unlocking a file asks for it.
  at least 8 characters; longer is safer (an administrator could reset the chip's count
  of wrong tries and guess for a long time). nobody, guard included, can show it to you again.
  new PIN (just Enter = not now): ********
  new PIN again: ********

  recovery code. write it on paper now and keep it away from this PC:

      11111-22222-33333-44444-55555-66666

  it opens everything without the PIN: on a new PC, after Windows is reinstalled, or
  when the PIN is forgotten. without the PIN and without this code the files are gone for good.
  type the recovery code from your paper: ********

  Security Vault is On.
  to use a file: right-click it, then  Unlock with guard.
```

### The status block with the vault on
```text
______________________________________________________________________________________

path      C:\Users\ojhas\guard-ui-demo\Photos
folder    Photos               1 of 2  ·  current
files     2                    newest  day1.jpg  00:29 today
lock      LOCKED               owner SYSTEM  ·  folder + folder above + 2 files
guard     running              last full check 00:30

--------------------------------------------------------------------------------

path      C:\Users\ojhas\guard-ui-demo\Docs
folder    Docs                 2 of 2
files     2                    newest  tax-2026.xlsx  00:29 today
lock      LOCKED               owner SYSTEM  ·  folder + folder above + 2 files
guard     running              last full check 00:30

______________________________________________________________________________________

version   guard 1.9
vault     Security Vault on
selected  Photos  ·  1 of 2
```

### `edit`
Commands that would work on the placeholders are paused:

```text
 guard> edit
  the Security Vault is on. type  security vault off  first, then  edit
```

### `security vault pin`
```text
 guard> security vault pin

  change the guard PIN. first the current one:
  PIN  (forgot it, or a new PC: type  recovery): ********
  new PIN: ********
  new PIN again: ********

  PIN is Changed Successfully.
```

### `app C:\WINDOWS\system32\WindowsPowerShell\v1.0\powershell.exe`
App-only with the vault on:

```text
 guard> app C:\WINDOWS\system32\WindowsPowerShell\v1.0\powershell.exe

  Photos  ·  only powershell.exe will open it
  account   guard-app-66d0a2          hidden, nobody signs in with it          ok
  access    only powershell.exe, on a working copy after your PIN; you, Explorer, AI agents: placeholders only ok
  your folders Desktop, Documents, Downloads, Pictures, Music, Videos the program may use them, like you ok
  shortcut  Windows PowerShell 5.1 - Photos (guard) <guard data>\links ok

  Folder is App-only: only powershell.exe opened from its shortcut can open it.
  the shortcut asks Windows' Yes, then your PIN. its files are in  C:\Users\guard-app-66d0a2\_guard  while it is open.
```

### `app off`
```text
 guard> app off
  access    you                       read and write again, still protected from deleting ok
  removed   the hidden account and the shortcut                                ok

  Folder is not App-only any more.
```

### `security vault off`
```text
 guard> security vault off

  Security Vault off: every file comes back as a normal file, still protected from deleting.
  PIN  (forgot it, or a new PC: type  recovery): ********

  Security Vault is Off.
```

## Unprotect

### `use 2`
```text
 guard> use 2
  switched
```

### `unprotect`
```text
 guard> unprotect

  Docs  ·  C:\Users\ojhas\guard-ui-demo\Docs  ·  2 files  ·  files stay, nothing is deleted

  Stop protecting this folder?
  > 1  yes
    2  no
  type 1 or 2 then Enter > 1

  unlocked  folder, folder above, 2 files                                      ok
  owner     folder + 2 files  back to you (ojhas)                              ok
  memory    _guard.json deleted here  ·  updated in 1 other folder             ok
  status    unprotected                                                        ok
  switched  to 1 of 1
```

### `unprotect all`
```text
 guard> unprotect all

  This stops protecting 1 folders. Nothing is deleted.
  type YES to continue, anything else to cancel > YES

  unlocked  folder, folder above, 2 files                                      ok
  owner     folder + 2 files  back to you (ojhas)                              ok
  memory    _guard.json deleted here                                           ok
  status    unprotected                                                        ok
```

### The start screen after everything is unprotected
```text
-------------------- Guard ---------------------

init                      protect the folder the terminal is in
init <path>               protect the folder at <path>
folders                   show all protected folders
use <n>                   switch to folder <n>
check                     check this PC's safety settings
security vault on         encrypt all folders (PIN)
security vault off        decrypt all folders (PIN)
help <command>            explain <command>
help all                  explain all commands
cls                       clear the screen
update                    install the newest guard
uninstall                 uninstall guard
exit                      exit guard

------------ All protected folders -------------

edit all                  unlock all folders
resume all                lock all folders again
skip all <pattern>        never lock <pattern> files, in all folders
unprotect all             unprotect all folders

------------------ This folder -----------------

Note: These commands apply to the selected folder.
      Tip: type folders, then use <n>

list                      show everything in this folder
edit                      unlock this folder
edit <name>               unlock only these files or folders
resume                    lock this folder again
delete <name>             delete these files or folders
delete all                delete everything in this folder
move <name>               copy or cut these files or folders
move all                  copy or cut everything in this folder
move folder               move this folder somewhere else
skip                      show never-locked files
skip <pattern>            never lock <pattern> files
skip remove <pattern>     lock <pattern> files again
unprotect                 unprotect this folder

---------- Access to specific program ----------

- To open vaulted folder
guard> app "C:\Program Files\MyApp\MyApp.exe"

______________________________________________________________________________________

folder    none yet
guard     running              nothing to protect

______________________________________________________________________________________

version   guard 1.9
vault     Security Vault off
selected  none
next      init / init <path>
```

