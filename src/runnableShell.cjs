// How a command of Bro's reaches the shell on Windows (contract 37). That is
// busybox-w32's `sh` (localSiteTools.cjs has its version), one program that is
// a small sh and the usual tools beside it. On a Mac bash gets the command as
// one of its words; here three things are in the way:
//
//   - Windows takes 32,767 letters for all words of a start together, and a
//     command may have 60,000. So it comes in through stdin, is read to its end
//     and then run: what reads stdin in it finds nothing, as on a Mac.
//   - This sh stays while a program it was told to `exec` runs, unless its own
//     parent has gone: then it ends at once, with 0. Its parent is the lock's
//     launcher, outside the box, and a box may not see what is outside. In the
//     brackets another sh is the parent.
//   - Windows' nowhere (NUL) is shut to a box on some PCs, so everything sent
//     to /dev/null would fail (rmyorston/busybox-w32#636, open on 2026-12-31).
//     There a file in the runnable's temporary folder takes its place, and an
//     empty one where something is read from it. What Bro wrote stays as it is
//     inside quotes and <<EOF: that is text, maybe a file of his.
//
// No Electron import, and nothing here starts a program.

/** No `?` or `*` in these: a Windows program looks for files by them itself. */
const RUN = '(eval "$(cat)"); exit';
const NOWHERE = [
  "NOWHERE=/dev/null NOTHING=/dev/null",
  '{ true > /dev/null; } 2> "$TMPDIR/nowhere" || { NOWHERE="$TMPDIR/nowhere" NOTHING="$TMPDIR/nothing"; : > "$NOTHING"; }',
].join("; ");

const TO_NOWHERE = /([<>][>|&]?)[ \t]*\/dev\/null(?=[\s;|&()<>`"]|$)/y;
const HERE = /<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([\w.-]+))/y;
/** $'…', where a backslash also keeps a quote from ending it. */
const ESCAPED = /\$'(?:\\[^]|[^'\\])*'?/y;
const PLAIN = /[^\\'"`$()#<>\n]+/y;

/**
 * The command with every `> /dev/null` that is one, and not a piece of text,
 * sent to $NOWHERE, and every `< /dev/null` read from $NOTHING.
 */
function withNowhere(command) {
  let out = "";
  let at = 0;
  /** What is open around this place: a quote, a bracket, a backquote. */
  const open = [];
  /** The ends of the <<EOF texts that begin on the next line. */
  let texts = [];
  const take = (pattern) => {
    pattern.lastIndex = at;
    return pattern.exec(command);
  };
  const pass = (length) => {
    out += command.slice(at, at + length);
    at += length;
  };
  /** As it is, up to and with `mark`; to the end where there is none. */
  const passTo = (mark, from = at) => {
    const found = command.indexOf(mark, from);
    pass((found === -1 ? command.length : found + mark.length) - at);
  };
  while (at < command.length) {
    const letter = command[at];
    const quoted = open.at(-1) === '"';
    if (letter === "\\") pass(2);
    else if (command.startsWith("$((", at)) passTo("))");
    else if (command.startsWith("$(", at)) {
      open.push("(");
      pass(2);
    } else if (letter === '"' || letter === "`") {
      if (open.at(-1) === letter) open.pop();
      else open.push(letter);
      pass(1);
    } else if (quoted) pass(1);
    else if (letter === "'") passTo("'", at + 1);
    else if (command.startsWith("$'", at)) pass(take(ESCAPED)[0].length);
    else if (letter === "(") {
      open.push("(");
      pass(1);
    } else if (letter === ")") {
      if (open.at(-1) === "(") open.pop();
      pass(1);
    } else if (letter === "#" && (at === 0 || /[\s;|&(]/.test(command[at - 1]))) {
      const end = command.indexOf("\n", at);
      pass((end === -1 ? command.length : end) - at);
    } else if (letter === "\n") {
      pass(1);
      for (const { end, tabs } of texts) {
        for (let line = null; line !== end && at < command.length;) {
          const from = at;
          passTo("\n");
          line = command.slice(from, at).replace(/\r?\n$/, "");
          if (tabs) line = line.replace(/^\t+/, "");
        }
      }
      texts = [];
    } else if (command.startsWith("<<<", at)) pass(3);
    else if (letter === "<" || letter === ">") {
      const nowhere = take(TO_NOWHERE);
      const here = nowhere ? null : take(HERE);
      if (nowhere) {
        out += nowhere[0].replace("/dev/null", () => (nowhere[1] === "<" ? "$NOTHING" : "$NOWHERE"));
        at += nowhere[0].length;
      } else {
        if (here) texts.push({ end: here[2] ?? here[3] ?? here[4], tabs: here[1] === "-" });
        pass(here ? here[0].length : 1);
      }
    } else pass(take(PLAIN)?.[0].length ?? 1);
  }
  return out;
}

/** The words `sh` starts with for one command, and what goes to its stdin. */
function commandForSh(command) {
  const input = command.includes("/dev/null") ? withNowhere(command) : command;
  return { args: ["-c", input === command ? RUN : `${NOWHERE}; ${RUN}`], input };
}

module.exports = { commandForSh, withNowhere };
