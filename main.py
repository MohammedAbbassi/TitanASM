import sys
from titan_asm.core.input_handler import InputHandler
from titan_asm.core.orchestrator import Orchestrator

def interactive_mode():
    print("\n[*] TitanASM Interactive Mode")
    print("[*] Enter 'exit' or 'quit' to stop.")
    
    # Initialize Orchestrator once to maintain state/settings if needed, 
    # though persistence is handled by ReportGenerator now.
    orch = Orchestrator(output_dir="reports", format="all")
    handler = InputHandler()
    
    while True:
        try:
            user_input = input("\n[?] Enter target (Domain/IP/CSV) > ").strip()
            if user_input.lower() in ["exit", "quit"]:
                print("[*] Exiting TitanASM.")
                break
                
            if not user_input:
                continue
                
            # Create a mock args object to reuse validate_target logic
            # This is a bit hacky but reuses the existing validation logic
            class MockArgs:
                domain = None
                ip = None
                list = None
                output = "reports"
                format = "all"
            
            args = MockArgs()
            
            # Simple heuristic to determine type
            if user_input.endswith(".csv"):
                args.list = user_input
            elif "/" in user_input or any(char.isdigit() for char in user_input) and not any(char.isalpha() for char in user_input.replace(".", "")):
                # likely IP or CIDR
                args.ip = user_input
            else:
                # assume domain
                args.domain = user_input
                
            try:
                targets = handler.validate_target(args)
                orch.run(new_targets=targets)
            except Exception as e:
                print(f"[!] Validation Error: {e}")
                
        except KeyboardInterrupt:
            print("\n[*] Exiting TitanASM.")
            break
        except Exception as e:
            print(f"[!] Unexpected Error: {e}")

def main():
    try:
        # Check if any arguments were passed (other than the script name)
        if len(sys.argv) > 1:
            # CLI Mode
            handler = InputHandler()
            args = handler.parse_args()
            targets = handler.validate_target(args)
            
            orch = Orchestrator(targets, output_dir=args.output, format=args.format)
            orch.run()
        else:
            # Interactive Mode
            interactive_mode()
            
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
