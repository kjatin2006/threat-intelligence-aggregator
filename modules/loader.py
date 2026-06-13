def load_file(path):
    try:
        with open(path, "r") as file:
            return file.read()
    except Exception as e:
        print("Error:", e)
        return ""
