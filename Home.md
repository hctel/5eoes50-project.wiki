During our Embedded Security course, we had to complete a black box attack on an Arduino Uno, later described as the "Vault". You can find details about the project briefing [here](https://github.com/parastuffs/Embedded-Security/wiki).

The goal is to acquire a salt+hash and to decode its associated secret.

# Target behaviour analysis
The first obvious thing to do was to check the serial monitor (pins 0 and 1). By opening a serial monitor on a computer on the [most used standard baud rates](https://lucidar.me/en/serialib/most-used-baud-rates-table/) we can figure out the actual target baud rate.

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
The target obviously wants us to attack it through another mean. Let's scan the digital pins for other active ones:
![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/pulseview_6to13.png)
<div align="center"><i>Traces of the upper range of the Arduino Uno digital pins activity on startup. D0 is pin 6, D7 is pin 13.</i></div>

We can clearly spot the integrated LED reset pattern on D7. We also notice some activity on D5 (Arduino pin 11), let's zoom into it:

![](https://raw.githubusercontent.com/hctel/5eoes50-project/refs/heads/master/screenshots/pulseview_6to13_zoom.png)
<div align="center"><i>Zoom on the activity on the digital pins right after startup.</i></div>

By looking at the timings between a falling and a rising edge we get a $\approx 104$ ns time delta. This matches a 9600 bps UART communication, so let's try seeing if this gives us some activity:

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
This already looks more promising! Let's try finding the Arduino RX by plugging into neighbouring pins and submitting a password:
```
Enter password:

*** local echo: yes ***
Enter password:

*** local echo: yes ***
pin 12
pin 10
>> ACCESS DENIED

Enter password:
```
Local echo was turned on to keep track of the attempts. We get nothing when transmitting to pin 12 but it seems to answer properly when we talk to the arduino through pin 10!

We also noticed the integrated LED (digital pin 13) blinks between when we press enter and get the Access Denied feedback. 

# Attack vector choice
Given what was figured out in the previous step, it would make sense to try a timing attack, and if it reveals to be not successful, a power analysis.

This leads to the following draft for the attack tree:
![](https://cdn-0.plantuml.com/plantuml/png/PL5TQ-Cm47pNhrWSECuSTp_XY1_kIg7Ga7wyR-MDBIfBHhiYDQN_lP8SWfAysFinCyoEjYmO94vMpQZVSI3eH5950JO-e4k3JmM0Mdo0PZSkR3HQwBGcvWQGOHuNzNLct_Van1mII8ntiD4Bkg8GcJGoGVEaq-IGrBIVfkXEo5MBqowDQ_YZZ1JWfTi_myu7MN4HKmKRQnpzwRq8zJNblnbY8F1Hu0rZ7r2ei783aCoUtVxxcAqtafKckh994cUO_P42e4ER3cVu0M8cumR04jBgEGFNlkRlewjH8RfRp2j6Ax13vgCF_PecykLXjTqxZpPjnKye_iek9gLVC2AFHISNDVM11dBz9QVJEVdcOiHCqjmQ61Vu_HT-djwdLQUY3CjZjAhyoY3dtAhyBMqLKAkgfYpFkRGgbTKY1z6g_2rjlgTLstH3dEmt) 

# Interfacing the target with the ChipWhisperer
To conduct the attack, we first need to disable the target integrated to the ChipWhisperer. 

The first step is to put the integrated target's GPIO into high impedance mode so it doesn't mess with the actual signals. A guide is available [here](https://github.com/parastuffs/Embedded-Security/wiki/Connecting-to-an-external-target#configure-the-embedded-target-as-high-z).

Next we need to prepare a breadboard circuit to interface the target chip. The setup schematic was inspired from the one below, taken from Chapter 9 (specifically p. 275) of Hardware Hacking Handbook:
![](https://private-user-images.githubusercontent.com/2773644/667513636-7f387740-80b9-4035-abe4-5a8c4704dcfe.png?jwt=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJnaXRodWIuY29tIiwiYXVkIjoicmF3LmdpdGh1YnVzZXJjb250ZW50LmNvbSIsImtleSI6ImtleTUiLCJleHAiOjE3OTE4ODM2NTYsIm5iZiI6MTc5MTg4MzM1NiwicGF0aCI6Ii8yNzczNjQ0LzY2NzUxMzYzNi03ZjM4Nzc0MC04MGI5LTQwMzUtYWJlNC01YThjNDcwNGRjZmUucG5nP1gtQW16LUFsZ29yaXRobT1BV1M0LUhNQUMtU0hBMjU2JlgtQW16LUNyZWRlbnRpYWw9QUtJQVZDT0RZTFNBNTNQUUs0WkElMkYyMDI2MTAxMyUyRnVzLWVhc3QtMSUyRnMzJTJGYXdzNF9yZXF1ZXN0JlgtQW16LURhdGU9MjAyNjEwMTNUMDkyMjM2WiZYLUFtei1FeHBpcmVzPTMwMCZYLUFtei1TaWduYXR1cmU9MDJkMzlmMGQzMTI2YzZhNmJmNTJlMzE0ODYwNWJhZTEyOTFhNTRiOWYyOGNjOGI1MDU2YmY3M2E5OTBkNGM1NiZYLUFtei1TaWduZWRIZWFkZXJzPWhvc3QmcmVzcG9uc2UtY29udGVudC10eXBlPWltYWdlJTJGcG5nIn0.xlonz4BthBr6aQi9Dr_KQl0tRxrMrQREe_7zTTKrheM)

To make it work with our target, we had to wire digital pins 10 and 11 (atmega pins 16 and 17) to the chipwhisperer's UART pins, and the pin 13 (atmega pin 19) to the chipwhisperer's TRIG input pin. 

We can now test if the notebook can talk to the target with the following code:
```py
%run "../../0.CW-NANO/chipwhisperer/jupyter/Setup_Scripts/Setup_Generic.ipynb"

scope = cw.scope()
target = cw.target(scope, cw.targets.SimpleSerial2)
target.baud = 9600

print("Boot message:", target.ser.read(50))
target.ser.write(b"1234\n")
print("Response:", target.ser.read(50))
```

This prints us the following output:
```
print("Boot message:", target.ser.read(50))   # read up to 50 bytes
 
# Send a wrong password
target.ser.write(b"1234\n")
print("Response:", target.ser.read(50))
```
The connection is therefore sucessuly made! 

# Implementing the attack
Let's use the lab's notebook as a starting canvas. We can define a `trace_guess` function which captures the power trace for a given guess:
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
    scope.adc.samples = 400
    target.ser.write((prev_guesses + pass_guess).encode() + b'\n')
    #print("Response:", target.ser.read(50))
    ret = scope.capture()
    if ret:
        print('Timeout happened during acquisition')

    trace = scope.get_last_trace()
    return trace
```
When plotting the traces, some clipping happens during the acquisition, so let's average a few captures:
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
    scope.adc.samples = 400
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