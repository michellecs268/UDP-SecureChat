Secure UDP Chat

Requirements:
- Python 3.6 or above
- pip-installed dependencies: `prompt_toolkit`, `pycryptodome`

To install the required libraries, run:  (Install this on both Alice and Bob's terminal!)
> pip install prompt_toolkit
> pip install pycryptodome

- Alice/setup.py
- Alice/config.txt       
- Alice/host.py         
- Bob/client.py


Step-by-Step How to Run Instructions:

   1. Run `setup.py` to generate the config file. (Alice/setup.py)
      > cd Alice
      > python setup.py

   2. This will create a file `config.txt` containing (p, g, H(PW)) with the hardcoded PW = "uow123".
      Bob must use this uow123 password.

   3. Then, run the host (Alice):
      > python host.py

   4. Open a separate terminal.

   5. Run the client (Bob/client.py):
      > cd Bob
      > python client.py

   6. Bob enter password:
      > uow123

   7. If correct, Bob will see:
      > Secure channel established with Alice.

   8. Now both parties can chat by typing messages.
      
   9. Type `exit` to end the chat.


- Ensure Alice runs `setup.py` before `host.py`
- Do NOT re-run `setup.py` after Bob starts `client.py` or it will break the handshake
- Use localhost (127.0.0.1) as required by the assignment