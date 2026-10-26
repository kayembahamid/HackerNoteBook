# searching through files

{% hint style="info" %}
Source: _Searching in Files_ ([Linux Training Academy](http://www.linuxtrainingacademy.com/)).
{% endhint %}

## Searching for text in ASCII files with grep

```bash
grep pattern file       # search for pattern in file
grep -v pattern file    # invert: return lines that do NOT match
```

```
$ cat secret
site: facebook.com
user: bob
pass: Abee!

$ grep user secret
user: bob

$ grep -v o secret
pass: Abee!
```

Common options:

| Option | Meaning                            |
| ------ | ---------------------------------- |
| `-i`   | Ignore case                        |
| `-c`   | Count the number of matching lines |
| `-n`   | Precede output with line numbers   |

```
$ grep -i User secret
user: bob
$ grep -ci User secret
1
$ grep -ni User secret
2:user: bob
```

## Searching for text in binary files with strings

Running `grep` against a binary file only reports whether a match was found, without the surrounding text. Use `strings` to pull printable text out of a binary first.

```
$ grep -i john BlueTrain.mp3
Binary file BlueTrain.mp3 matches

$ strings BlueTrain.mp3 | grep -i john
John Coltrane
John Coltrane
```

## Pipes

The pipe (`|`) takes the standard output of the preceding command and passes it as the standard input to the next. Error messages ("standard error") are not passed along the pipe.

You can chain as many commands as you need:

```bash
strings BlueTrain.mp3 | grep -i john | head -1
# John Coltrane
```

### cut

```bash
cut [file]         # cut out selected portions (standard input if file omitted)
cut -d delimiter   # use delimiter as the field separator
cut -f N           # display the Nth field
```

Extract 'Coltrane' from 'John Coltrane' using a space delimiter and field 2:

```bash
strings BlueTrain.mp3 | grep -i john | head -1 | cut -d ' ' -f 2
# Coltrane
```

### Chaining small commands

Many small commands each do one thing well: `awk`, `cat`, `cut`, `fmt`, `join`, `less`, `more`, `nl`, `pr`, `sed`, `seq`, `sort`, `tr`, `uniq`. Chain them with pipes. For example, find all users named "bob" in `/etc/passwd` and print them alphabetically in a table:

```bash
grep bob /etc/passwd | cut -f1,5 -d: | sort | sed 's/:/ /' | column -t
```

```
bob    Bob
bobb   Bob Barker
bobd   Bob Dylan
bobdjr Robert Downey
bobh   Bob Hope
bobs   Bob Saget
```

### Pipe output to a pager

If a command produces a lot of output, pipe it to `more` or `less` so it doesn't scroll off the screen:

```bash
grep bob /etc/passwd | less
ls -l /usr/bin | less
ps -ef | more
```
