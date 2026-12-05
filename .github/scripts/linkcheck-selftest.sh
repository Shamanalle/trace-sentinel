#!/usr/bin/env bash
# Self-test for LinkCheck.java: a tiny "library" changes between two versions in every way the check
# must catch, and a "plugin" built against the first version is checked against the second.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
cd "${work}"
mkdir -p v1 v2 plugin

cat > v1/Lib.java <<'JAVA'
package lib;
public abstract class Lib {
    public int field;
    public int size() { return 1; }
    public void draw(int x) { }
    public static void util() { }
    public void kept() { }
}
JAVA
cat > v2/Lib.java <<'JAVA'
package lib;
public abstract class Lib {
    public long size() { return 1; }
    public void draw(long x) { }
    public void util() { }
    public void kept() { }
    public abstract void tick();
}
JAVA
cat > Plugin.java <<'JAVA'
package plugin;
public class Plugin extends lib.Lib {
    @Override public void draw(int x) { }
    public int go() { lib.Lib.util(); kept(); return size() + field; }
}
JAVA

javac -d v1 v1/Lib.java
javac -d v2 v2/Lib.java
javac -cp v1 -d plugin Plugin.java
jar cf plugin.jar -C plugin .
echo "v1" > ref.txt
echo "v2" > target.txt

# Same classpath on both sides: nothing to report
java "${here}/LinkCheck.java" plugin.jar ref.txt ref.txt

# Changed library: every change must be reported, the unchanged method must not
set +e
java "${here}/LinkCheck.java" plugin.jar ref.txt target.txt > out.txt
status=$?
set -e
cat out.txt
[ "${status}" -eq 1 ] || { echo "expected exit code 1, got ${status}"; exit 1; }
for expected in '.size()I' 'lib/Lib.util()V' '.field:I' 'override plugin/Plugin.draw(I)V' 'abstract methods left in plugin/Plugin'; do
    grep -F "DIFF" out.txt | grep -qF "${expected}" || { echo "not reported: ${expected}"; exit 1; }
done
if grep -F "DIFF" out.txt | grep -qF 'kept()V'; then
    echo "reported an unchanged method"
    exit 1
fi
# A reviewed difference listed in an allowed file is reported but does not fail the check
printf '# reviewed\nmethod lib/Lib.util()V\n' > allowed.txt
set +e
java "${here}/LinkCheck.java" plugin.jar ref.txt target.txt allowed.txt > out2.txt
set -e
grep -q '^ALLOWED method lib/Lib.util()V' out2.txt || { echo "allowed difference not marked"; exit 1; }
if grep -q '^DIFF method lib/Lib.util()V' out2.txt; then
    echo "allowed difference still counted"
    exit 1
fi
grep -q '1 reviewed and allowed' out2.txt || { echo "allowed count missing"; exit 1; }

echo "LinkCheck self-test passed"
