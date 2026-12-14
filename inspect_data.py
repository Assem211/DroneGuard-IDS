from pathlib import Path
import pandas as pd

files = sorted(Path("data/uav").rglob("*.csv"))
files += sorted(Path("data").glob("*.csv"))

print("=" * 60)
print("DroneGuard - Dataset Analysis")
print("=" * 60)

for file in files:
    print("\nFILE:", file)

    try:
        df = pd.read_csv(file, nrows=10000, low_memory=False)
        df.columns = df.columns.str.strip()

        print("Sample rows:", len(df))
        print("Columns:", len(df.columns))

        print("\nColumn names:")
        for col in df.columns:
            print("-", col)

        for col in df.columns:
            if any(k in col.lower() for k in
                   ["label", "attack", "class", "target"]):
                print("\nPossible target:", col)
                print(df[col].value_counts().head(20))

    except Exception as e:
        print("Error:", e)

print("\nDataset inspection completed")
