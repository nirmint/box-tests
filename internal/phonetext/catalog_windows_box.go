package phonetext

// The commands of a bot run in a closed box on Windows too. The first group says what no program without administrator rights
// can close there, the second why a command did not run. The words for the other seven languages of the apps are in
// windows_box.json.
var (
	WindowsBoxNetwork  = define("windows.box.network", "On Windows a bot's commands can use the internet.")
	WindowsBoxLocal    = define("windows.box.local", "On Windows a bot's commands can speak to other programs on this server that wait for calls.")
	WindowsBoxPrograms = define("windows.box.programs", "On Windows a bot's commands can get in the way of other programs of yours and even end them, but not this agent.")
	WindowsBoxCopies   = define("windows.box.copies", "Windows may keep older copies of your files. A bot's commands can read a hidden file in a copy from before it was hidden.")
	WindowsBoxAll      = define("windows.box.all", "On Windows a folder is hidden from the commands of all bots or of none, and each bot's commands can read the work folders of the others.")
	WindowsBoxLower    = define("windows.box.lower", "A program that lies in a bot's work folder runs with fewer rights, also when you start it yourself.")
	WindowsBoxMoved    = define("windows.box.moved", "A file that you move out of a bot's work folder can still be changed by the commands of this bot. A copy cannot.")
	WindowsBoxLate     = define("windows.box.late", "A file that you move into a hidden folder is hidden from the next command on. A command that runs already can still read it.")
	WindowsBoxDrives   = define("windows.box.drives", "Drives that keep no rights for files, such as most USB sticks, are open to a bot's commands.")
	WindowsBoxShell    = define("windows.box.shell", "Git's own shell does not run in the closed box on Windows, so Git hooks and shell scripts do not run there.")

	WindowsBoxAccept     = define("windows.box.refused.network", "This bot may not use the internet, but Windows cannot close it for a single program. Its commands do not run until you accept that.")
	WindowsBoxService    = define("windows.box.refused.service", "Windows' service \"Secondary Logon\" (seclogon) is switched off. A bot's commands need it: switch it on in the Windows app \"Services\".")
	WindowsBoxAntivirus  = define("windows.box.refused.antivirus", "Your antivirus removed it: {file}", "file")
	WindowsBoxAdmin      = define("windows.box.refused.administrator", "This program asks for administrator rights: {file}. A bot's commands never get them.", "file")
	WindowsBoxProgram    = define("windows.box.refused.program", "This program does not start in the closed box: {file} ({reason})", "file", "reason")
	WindowsBoxMissing    = define("windows.box.refused.missing", "The folder {folder} is not there.", "folder")
	WindowsBoxDrive      = define("windows.box.refused.drive", "The folder {folder} is on a drive that keeps no rights for files, such as a USB stick or a network drive. On Windows a bot needs a folder on a built-in drive.", "folder")
	WindowsBoxLink       = define("windows.box.refused.link", "The folder {folder} leads to another one: {real}. Choose that one itself.", "folder", "real")
	WindowsBoxSystem     = define("windows.box.refused.system", "The folder {folder} holds Windows itself, this agent or all your files. Choose a folder of its own for the bot.", "folder")
	WindowsBoxHidden     = define("windows.box.refused.hidden", "The folder {folder} is hidden from one bot and the work folder of another. On Windows a folder is hidden from all bots or from none.", "folder")
	WindowsBoxOwner      = define("windows.box.refused.owner", "You may not change the rights of the folder {folder}, so no bot can work there. Choose a folder that is yours.", "folder")
	WindowsBoxCannotHide = define("windows.box.refused.hide", "This cannot be hidden from the bot's commands: {file} ({reason}). So they do not run.", "file", "reason")
	WindowsBoxFailed     = define("windows.box.refused.failed", "The closed box for a bot's commands does not work on this server, so they do not run: {reason}", "reason")
)
