import multiprocessing as mp
def work(x):
    import idna                         # loaded only inside the forked worker
    return idna.encode("example.com").decode() + str(x)
if __name__ == "__main__":
    ctx = mp.get_context("fork")
    with ctx.Pool(1) as pool:
        print(pool.map(work, [1]))
