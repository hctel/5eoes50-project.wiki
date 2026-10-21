During our Embedded Security course, we had to complete a black box attack on an Arduino Uno, later described as the "Vault". You can find details about the project briefing [here](https://github.com/parastuffs/Embedded-Security/wiki).

The goal is to acquire a salt and hash and decode the associated secret.

We know* that:
* The password uses ASCII characters in the decimal range 33 (!) to 126 (~).
* For the duration of the password verification, the pin `13` is pulled high. It stays low otherwise.
* The first character of the password is `f`.

*\*: Understand that we were given [hints](https://github.com/parastuffs/Embedded-Security/wiki/Hints)*

# Target behavior analysis
The first obvious thing to do was to check the serial monitor (pins 0 and 1). By opening a serial monitor on a computer and trying the [most commonly used standard baud rates](https://lucidar.me/en/serialib/most-used-baud-rates-table/), we can determine the target's baud rate.

When trying to open the serial monitor with a 115200 baud rate, we get the following output:
```
❯ picocom -b 115200 /dev/ttyACM0
picocom v3.1

port is        : /dev/ttyACM0
flowcontrol    : none
baudrate is    : 115200
parity is      : none
databits are   : 8
stopbits are   : 1
escape is      : C-a
local echo is  : no
noinit is      : no
noreset is     : no
hangup is      : no
nolock is      : no
send_cmd is    : sz -vv
receive_cmd is : rz -vv -E
imap is        :
omap is        :
emap is        : crcrlf,delbs,
logfile is     : none
initstring     : none
exit_after is  : not set
exit is        : no

Type [C-a] [C-h] to see available commands
Terminal ready

Welcome to the vault. This is not the main entrance.
```
The target obviously expects us to attack it by another means. Let's scan the digital pins for other activity:
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/pulseview_6to13.png)
<div align="center"><i>Traces of the upper range of the Arduino Uno digital pins activity on startup. D0 is pin 6, D7 is pin 13.</i></div>

We can clearly spot the integrated LED's reset pattern on D7. We also notice some activity on D5 (Arduino pin 11). Let's zoom in on it:

![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/pulseview_6to13_zoom.png)
<div align="center"><i>Zoom on the activity on the digital pins right after startup.</i></div>

By looking at the timing between a falling edge and a rising edge, we get a time delta of $\approx 104$ ns. This matches a 9600-baud UART bit period, so let's see whether this reveals any activity:

```
❯ picocom -b 9600 /dev/ttyUSB0
picocom v3.1

port is        : /dev/ttyUSB0
flowcontrol    : none
baudrate is    : 9600
parity is      : none
databits are   : 8
stopbits are   : 1
escape is      : C-a
local echo is  : no
noinit is      : no
noreset is     : no
hangup is      : no
nolock is      : no
send_cmd is    : sz -vv
receive_cmd is : rz -vv -E
imap is        :
omap is        :
emap is        : crcrlf,delbs,
logfile is     : none
initstring     : none
exit_after is  : not set
exit is        : no

Type [C-a] [C-h] to see available commands
Terminal ready
Enter password:
```
This already looks more promising! Let's try finding the Arduino's RX pin by connecting to neighboring pins and submitting a password:
```
Enter password:

*** local echo: yes ***
Enter password:
pin 12
pin 10
>> ACCESS DENIED

Enter password:
```
Local echo was turned on to keep track of the attempts. We get no response when transmitting to pin 12, but the Arduino appears to respond correctly when we communicate through pin 10!

We also noticed that the integrated LED (digital pin 13) blinks between the moment we press Enter and the moment we receive the “ACCESS DENIED” feedback.

Our first thought is to try a power-analysis attack on the device. The next section will show whether this is feasible.

# Interfacing the target with the ChipWhisperer
Let's use a ChipWhisperer Nano to attack the Vault. It allows us to send UART commands and measure a voltage (in this case, the supply voltage after it passes through a shunt resistor) using [a handy Jupyter Notebook](https://github.com/hctel/5eoes50-project/blob/master/notebook/attack_impl.ipynb). 

To conduct the attack, we first need to disable the target integrated into the ChipWhisperer.

The first step is to put the integrated target's GPIO into high-impedance mode so it doesn't interfere with the signals. A guide is available [here](https://github.com/parastuffs/Embedded-Security/wiki/Connecting-to-an-external-target#configure-the-embedded-target-as-high-z).

We also have to disconnect the integrated target's Measure and Glitch pads from the ChipWhisperer. This can be done by desoldering the two pads on the target side (circled in blue in the following picture):
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/cwnano.png)

Next, we need to prepare a breadboard circuit to interface with the target chip. The setup schematic was inspired from the one below, taken from Chapter 9 (specifically p. 275) of Hardware Hacking Handbook (ISBN 978-1593278748):
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/Arduino_ext_target.png)


*Note that Probe A was connected by the schematic's author for their implementation. It won't be needed here. The UART bus (green wires) present on the schematic isn't mandatory either, but it can be used to reflash the microcontroller if needed.*

This step allows us to measure only the current flowing into the ATmega's CPU and filter the signal more effectively. If we left the target on the Arduino, we would also measure other currents (from the embedded USB-to-TTL converter, integrated voltage regulators, and so on), which could lead to inaccurate measurements.

By consulting the [ChipWhisperer 20-pin connector documentation](https://chipwhisperer.readthedocs.io/en/latest/Capture/20-pin-connector.html#pin-descriptions) we can figure out the following connections:

|Arduino Uno pin|ATmega328P pin|CW 20-Pin|Pin Description|
|-|-|-|-|
|10|16|12|RX (ATmega side)|
|11|17|10|TX (ATmega side)|
|13|19|16|Trigger (Integrated LED)|
|GND|(Any breadboard ground)|2|Ground|
|+5V|(Any breadboard +5V)|8|VREF|
|/|7 ("Probe B")|Measure center pin|Shunt voltage|
|GND|8|Measure outer pins|Measure ground|

We can now test whether the notebook can communicate with the target using the following code:
```py
%run "../../0.CW-NANO/chipwhisperer/jupyter/Setup_Scripts/Setup_Generic.ipynb"

scope = cw.scope()
target = cw.target(scope, cw.targets.SimpleSerial2)
target.baud = 9600

print("Boot message:", target.ser.read(50))
target.ser.write(b"1234\n")
print("Response:", target.ser.read(50))
```

This produces the following output:
```py
print("Boot message:", target.ser.read(50))   # read up to 50 bytes
 
# Send a wrong password
target.ser.write(b"1234\n")
print("Response:", target.ser.read(50))
```
The connection has therefore been established successfully!

# Implementing the attack
Let's use the [labs notebook](https://github.com/newaetech/chipwhisperer-jupyter/blob/dee4ddd71fa534457b97df6880ad4fecbc77bb94/courses/sca101/Lab%202_1B%20-%20Power%20Analysis%20for%20Password%20Bypass%20(MAIN).ipynb) as a starting point. We can define a `trace_guess` function that captures the power trace for a given guess:
```py
def trace_guess(pass_guess, prev_guesses):
    reset_target(scope)
    num_char = target.in_waiting()
    while num_char > 0:
        target.read(num_char, 10)
        time.sleep(0.01)
        num_char = target.in_waiting()
    scope.reset_clock_phase()
    scope.arm()
    target.ser.write((prev_guesses + pass_guess).encode() + b'\n')
    #print("Response:", target.ser.read(50))
    ret = scope.capture()
    if ret:
        print('Timeout happened during acquisition')

    trace = scope.get_last_trace()
    return trace
```
When plotting the traces, we see some clipping during acquisition, so let's average a few captures:
```py
def one_trace_guess(pass_guess, prev_guesses):
    reset_target(scope)
    num_char = target.in_waiting()
    while num_char > 0:
        target.read(num_char, 10)
        time.sleep(0.01)
        num_char = target.in_waiting()
    scope.reset_clock_phase()
    scope.arm()
    target.ser.write((prev_guesses + pass_guess).encode() + b'\n')
    #print("Response:", target.ser.read(50))
    ret = scope.capture()
    if ret:
        print('Timeout happened during acquisition')

    trace = scope.get_last_trace()
    return trace

def trace_guess(pass_guess, prev_guesses=""):
    traces = []
    for i in range(5):
        trace = one_trace_guess(pass_guess, prev_guesses)
        traces.append(trace)
    return np.mean(traces, axis=0)
```
Plotting the averaged traces gives us the following graph:
![](https://github.com/hctel/5eoes50-project/blob/master/screenshots/5avg-trace-allchars.png)

We can see some power draw at the beginning of the capture. Let's focus on that part to run our attack:
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/5avg-trace-allchars-zoom.png)

We can clearly see that the trace for `f` (dashed cyan) differs from all the other power traces around sample #225. This supports our idea of exploiting a power-analysis vulnerability in the target.

We want to score each character based on how far its trace is from the mean power-draw trace. We can do this using NumPy:
```py
meas = {}
for char in LIST_OF_VALID_CHARACTERS:
    trace = trace_guess(char, prev_guesses)[100:300]
    meas[char] = trace
    print(f"Character: {char}")

chars = sorted(meas)
meas_matrix = np.vstack([meas[char] for char in chars])

mean_trace = np.mean(meas_matrix, axis=0)
power_deltas = meas_matrix - mean_trace
```

We also want to limit the analysis to a subset of samples so that noise does not receive an artificially high score. We calculate the score only at the point where the spread is greatest:
```py
spread = np.max(np.abs(power_deltas), axis=0)
leak_time = int(np.argmax(spread))

scores = np.abs(power_deltas[:, leak_time])
```

Let's put everything together in a function that we can use in a loop to find the password:
```py
def get_max_letter(prev_guesses=""):
    meas = {}
    for char in LIST_OF_VALID_CHARACTERS:
        trace = trace_guess(char, prev_guesses)[100:300]
        meas[char] = trace
        print(f"Character: {char}")

    chars = sorted(meas)
    meas_matrix = np.vstack([meas[char] for char in chars])

    mean_trace = np.mean(meas_matrix, axis=0)
    power_deltas = meas_matrix - mean_trace

    spread = np.max(np.abs(power_deltas), axis=0)
    leak_time = int(np.argmax(spread))

    scores = np.abs(power_deltas[:, leak_time])

    plt.figure(figsize=(12, 6))
    for char, score in zip(chars, scores):
        print(f"Character: {char}, Score: {score}")
        plt.title(f"Leakage at sample {leak_time}, prev guesses: '{prev_guesses}'")
        plt.bar(char, score, color='red' if score == np.min(scores) else 'green' if score == np.max(scores) else 'blue')

    plt.show()
    return chars[np.argmax(scores)]
```

When testing the function with no previous guesses, we get the following scores:
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/scores_prevempty.png)
The top candidate appears to be `f`, which matches the hint we were given!

Let's put the `get_max_letter` function into a loop to crack the entire password:
```py
found_pass = ""
while True:
    next_char = get_max_letter(found_pass)
    found_pass += next_char
    print(f"Found password so far: {found_pass}")
```

This code works well, but it can't detect when the password has been found. Let's add this small part right before the return of `one_trace_guess`:
```py
response = target.ser.read(34)
if ">> ACCESS DENIED" not in response:
    raise EndOfPasswordRunException("Unexpected response from target, expected '>> ACCESS DENIED'")
```
This detects when access is no longer denied and raises an exception that can be caught later.

Putting all of this together, we can write the following code to exit the loop when the password is found:
```py
found_pass = ""
while True:
    try:
        next_char = get_max_letter(found_pass)
        found_pass += next_char
        print(f"Found password so far: {found_pass}")
    except EndOfPasswordRunException as e:
        found_pass += e.message # NOTE: EndOfPasswordException is also caught in get_max_letter() and re-raised from there with the tested character
        print(f"Found password so far: {found_pass}")
        break


print("Password found!!")
print(f"Final password: {found_pass}")
```

## Attack run
*Note: the whole attack run notebook is available [here](https://github.com/hctel/5eoes50-project/blob/master/notebook/attack_impl.ipynb).*

One attack takes around 20 minutes because of Python's processing time and the 10 traces captured and averaged for each character.

Once the attack is over, the target rewards us with the secret we've been looking for:
```
Found password so far: f7-@Jp0w
Password found!!
Final password: f7-@Jp0w
Now testing the password...
Response: ed section
Here is your salt: 643A3823
Here is your hash: 35F14EE7A7BA11A4852335A7D8D60E5B49F6EEDE46627CDA79CCA8D043AC028A
```

# Countermeasure
By examining the Vault's source code, we can easily see that the password is verified iteratively. We can therefore imagine implementing some dummy code that runs only to randomly mess up the power draw without any effect on the original purpose.

As a source of randomness, we can read from a floating analog input pin. The ways to increase power draw are then only limited by imagination. The following code was added to the password check function:
```cpp
int analogReadResult = analogRead(A0);
for(int j = 0; j < analogReadResult; j++) {
  3.14145225 * ((float) analogRead(A0)) / 2;
}
```

Let's run a few attack attempts against the first letter:
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/countermeasure-test/screenshots/post_countermeasure_1.png)
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/countermeasure-test/screenshots/post_countermeasure_2.png)
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/countermeasure-test/screenshots/post_countermeasure_3.png)

We can clearly see that the score for each character changes completely between runs. The implemented patch therefore makes our attack more difficult to exploit.

Moreover, the sample at which the leakage is analysed is always different (between 118 and 245 on these three runs). This further demonstrates that the countermeasure successfully disrupts our attack.

Finally, let's compare the power traces for each character, before and after the patch:
### Before the patch
![](https://github.com/hctel/5eoes50-project/blob/countermeasure-test/screenshots/5avg-trace-allchars.png?raw=true)
### After the patch
![](https://github.com/hctel/5eoes50-project/blob/countermeasure-test/screenshots/5avg-trace-allchars-postcm.png?raw=true)

When zooming into the leaking section:
### Before the patch
![](https://github.com/hctel/5eoes50-project/blob/countermeasure-test/screenshots/5avg-trace-allchars-zoom.png?raw=true)
### After the patch
![](https://github.com/hctel/5eoes50-project/blob/countermeasure-test/screenshots/5avg-trace-allchars-postcm-zoom.png?raw=true)

We can clearly see that the randomness obscures the leakage, undermining our attack method.

# Final attack tree
Our attack can be modelled with this attack tree:
![](https://github.com/hctel/5eoes50-project/blob/master/screenshots/attacktree.png?raw=true)

Note that the countermeasure in the "Exploitation" section is only proposed. Neither the attack tree nor this write-up covers how to bypass this countermeasure.

# Vulnerability analysis
Our attack on the device receives a [score of 2.4 (Low)](## "Result Vector: CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:L/SI:N/SA:N/MAV:P/MAC:L/MAT:N/MPR:N/MUI:N/MVC:L/MVI:N/MVA:N/MSC:L/MSI:N/MSA:N/AU:N/R:A/V:D/RE:L.") on the CVSS v4.0 Calculator. 

That low score reflects the fact that the attack requires physical access to the device and has only a limited impact on the Confidentiality: only the hash and salt were retrieved, the secret phrase wasn't. Regarding Integrity, the secret cannot be changed without extensive means as it's declared as a `const` in the source code (stored in ROM). Our attack doesn't impact the Availability aspect, as it wasn't its main focus. Moreover, the best attack on an embedded system to impact its availability remains using a hammer on it*.

Regardig the vulnerability our attack focuses on, the best countermeasure would be to introduce some randomness in the password check (as [previously done](# Countermeasure) or by comparing hashes of the password) or to stop using an early-exit password check.

*\*: Course slides: [ES5T-T1] Embedded Security/02/v2.0.1, p. 18*

