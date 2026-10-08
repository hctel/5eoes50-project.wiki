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

We also noticed the integrated LED blinks between when we press enter and get the Access Denied feedback. 

# Attack vector choice
Given what was figured out in the previous step, it would make sense to try a timing attack, and if it reveals to be not successful, a power analysis.

This leads to the following draft for the attack tree:
![](https://cdn-0.plantuml.com/plantuml/png/PL5TQ-Cm47pNhrWSECuSTp_XY1_kIg7Ga7wyR-MDBIfBHhiYDQN_lP8SWfAysFinCyoEjYmO94vMpQZVSI3eH5950JO-e4k3JmM0Mdo0PZSkR3HQwBGcvWQGOHuNzNLct_Van1mII8ntiD4Bkg8GcJGoGVEaq-IGrBIVfkXEo5MBqowDQ_YZZ1JWfTi_myu7MN4HKmKRQnpzwRq8zJNblnbY8F1Hu0rZ7r2ei783aCoUtVxxcAqtafKckh994cUO_P42e4ER3cVu0M8cumR04jBgEGFNlkRlewjH8RfRp2j6Ax13vgCF_PecykLXjTqxZpPjnKye_iek9gLVC2AFHISNDVM11dBz9QVJEVdcOiHCqjmQ61Vu_HT-djwdLQUY3CjZjAhyoY3dtAhyBMqLKAkgfYpFkRGgbTKY1z6g_2rjlgTLstH3dEmt) 