import time
import zipfile
import hashlib
from dilithium_py.dilithium import Dilithium5
from tabulate import tabulate
import io
import logging

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Utility function to print elapsed time
def print_elapsed_time(start_time, step_name):
    elapsed_time = time.time() - start_time
    logger.info(f"{step_name} took {elapsed_time:.6f} seconds.")
    return elapsed_time

# Encryption class
class Encryption:
    def __init__(self):
        self.steps = []
        self.times = []
        self.results = []

    def key_generation(self):
        start_time = time.time()
        logger.info("Generating public and private key pair...")
        pk, sk = Dilithium5.keygen()
        key_gen_time = print_elapsed_time(start_time, "Key pair generation")

        # Key and signature sizes in bytes
        public_key_size = len(pk)
        secret_key_size = len(sk)

        # Log the sizes
        logger.info(f"Public Key size: {public_key_size} bytes")
        logger.info(f"Private Key size: {secret_key_size} bytes")

        self.steps.append("Key Generation")
        self.times.append(key_gen_time)
        self.results.append(f"Public Key: {public_key_size} bytes, Private Key: {secret_key_size} bytes")

        return pk, sk

    def file_read(self, file_path):
        start_time = time.time()
        logger.info(f"Reading the file from: {file_path}")
        try:
            with open(file_path, "rb") as file:
                file_data = file.read()
            data_gen_time = print_elapsed_time(start_time, "Reading file")

            self.steps.append("File Reading")
            self.times.append(data_gen_time)
            self.results.append(f"File size: {len(file_data)} bytes")

            return file_data
        except Exception as e:
            logger.error(f"Error reading file: {e}")
            return None

    def compression(self, file_data, compress=True):
        start_time = time.time()
        if compress:
            logger.info("Compressing the file data...")
            compressed_data = io.BytesIO()
            with zipfile.ZipFile(compressed_data, 'w', zipfile.ZIP_DEFLATED) as zipf:
                zipf.writestr('file_data', file_data)

            compressed_data.seek(0)
            compression_time = print_elapsed_time(start_time, "Data Compression")

            self.steps.append("Compression")
            self.times.append(compression_time)
            self.results.append(f"Compressed size: {len(compressed_data.getvalue())} bytes")

            return compressed_data
        else:
            logger.info("Skipping compression...")
            compressed_data = io.BytesIO(file_data)
            compression_time = print_elapsed_time(start_time, "Skipping Compression")

            self.steps.append("No Compression")
            self.times.append(compression_time)
            self.results.append(f"Original size: {len(compressed_data.getvalue())} bytes")

            return compressed_data

    def hashing(self, compressed_data):
        start_time = time.time()
        logger.info("Hashing the data (SHA-256)...")
        hashed_msg = hashlib.sha256(compressed_data.getvalue()).digest()
        hash_time = print_elapsed_time(start_time, "Hashing the message")

        self.steps.append("Hashing")
        self.times.append(hash_time)
        self.results.append(f"Hash length: {len(hashed_msg)} bytes")

        return hashed_msg

    def signing(self, compressed_data, sk):
        start_time = time.time()
        logger.info("Signing the data...")

        # Convert the message to binary before signing
        msg = compressed_data.getvalue()
        sig = Dilithium5.sign(sk, msg)
        sig_binary = bytes(sig)

        # Log the size of the signature
        signature_size = len(sig_binary)
        logger.info(f"Signature size: {signature_size} bytes")

        sign_time = print_elapsed_time(start_time, "Signing the message")

        self.steps.append("Signing")
        self.times.append(sign_time)
        self.results.append(f"Signature length: {signature_size} bytes")

        return sig_binary

    def summary(self):
        logger.info("\n--- Summary ---")
        headers = ["Step", "Time (seconds)", "Result"]
        table = tabulate(zip(self.steps, self.times, self.results), headers, tablefmt="grid")
        logger.info(table)


# Decryption class
class Decryption:
    def __init__(self, pk, sk, sig_binary, compressed_data, file_data, compressed=True):
        self.pk = pk
        self.sk = sk
        self.sig_binary = sig_binary
        self.compressed_data = compressed_data
        self.file_data = file_data
        self.compressed = compressed
        self.steps = []
        self.times = []
        self.results = []

    def verification(self):
        start_time = time.time()
        logger.info("Verifying the signature with the correct public key...")
        try:
            if Dilithium5.verify(self.pk, self.compressed_data.getvalue(), self.sig_binary):
                verification_time = print_elapsed_time(start_time, "Verification with correct public key")

                self.steps.append("Verification (Correct)")
                self.times.append(verification_time)
                self.results.append("Succeeded")
                return True
        except Exception as e:
            logger.error(f"Error during signature verification: {e}")
            verification_time = print_elapsed_time(start_time, "Verification with correct public key")

            self.steps.append("Verification (Correct)")
            self.times.append(verification_time)
            self.results.append("Failed")
            return False

    def decompression(self):
        start_time = time.time()
        if not self.compressed:
            logger.info("Skipping decompression as the data was not compressed.")
            decompressed_data = self.compressed_data.getvalue()
            decompression_time = print_elapsed_time(start_time, "Skipping Decompression")

            self.steps.append("No Decompression")
            self.times.append(decompression_time)
            self.results.append(f"Original data size: {len(decompressed_data)} bytes")

            return decompressed_data

        logger.info("Decompressing the data...")
        self.compressed_data.seek(0)
        try:
            with zipfile.ZipFile(self.compressed_data, 'r') as zipf:
                decompressed_data = zipf.read('file_data')

            decompression_time = print_elapsed_time(start_time, "Decompression")
            self.steps.append("Decompression")
            self.times.append(decompression_time)
            self.results.append(f"Decompressed size: {len(decompressed_data)} bytes")

            return decompressed_data
        except zipfile.BadZipFile:
            logger.error("Error: The file is not a valid zip file.")
            decompression_time = print_elapsed_time(start_time, "Decompression")

            self.steps.append("Decompression")
            self.times.append(decompression_time)
            self.results.append("Failed")

            return None

    def decompression_verification(self, decompressed_data):
        start_time = time.time()
        logger.info("Verifying decompressed data matches original data...")
        if decompressed_data == self.file_data:
            decompression_verification_time = print_elapsed_time(start_time, "Decompression Verification")

            self.steps.append("Decompression Verification")
            self.times.append(decompression_verification_time)
            self.results.append("Succeeded")
            return True
        else:
            decompression_verification_time = print_elapsed_time(start_time, "Decompression Verification")

            self.steps.append("Decompression Verification")
            self.times.append(decompression_verification_time)
            self.results.append("Failed")
            return False

    def summary(self):
        logger.info("\n--- Summary ---")
        headers = ["Step", "Time (seconds)", "Result"]
        table = tabulate(zip(self.steps, self.times, self.results), headers, tablefmt="grid")
        logger.info(table)


# Example usage
if __name__ == "__main__":
    encryption = Encryption()
    
    file_path = input("Enter the file path to read: ")
    pk, sk = encryption.key_generation()
    file_data = encryption.file_read(file_path)
    if file_data is None:
        exit(1)

    compressed_data = encryption.compression(file_data)
    hashed_msg = encryption.hashing(compressed_data)
    sig_binary = encryption.signing(compressed_data, sk)

    decryption = Decryption(pk, sk, sig_binary, compressed_data, file_data)
    verification_result = decryption.verification()
    decompressed_data = decryption.decompression()
    decompression_verification_result = decryption.decompression_verification(decompressed_data)

    encryption.summary()
    decryption.summary()
