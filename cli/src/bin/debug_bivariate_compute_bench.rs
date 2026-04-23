use anyhow::{ensure, Result};
use clap::Parser;
use cli::debug_bivariate::run_debug_bivariate_compute_benchmark;

#[derive(Parser)]
#[clap(version)]
struct Args {
    #[clap(long, default_value = "8,16,32,64")]
    nodes: String,

    #[clap(long, default_value_t = 20)]
    iterations: usize,
}

fn parse_nodes(raw: &str) -> Result<Vec<usize>> {
    let nodes = raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<usize>())
        .collect::<std::result::Result<Vec<_>, _>>()?;

    ensure!(!nodes.is_empty(), "nodes list must not be empty");
    Ok(nodes)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let nodes = parse_nodes(&args.nodes)?;

    let rows = run_debug_bivariate_compute_benchmark(&nodes, args.iterations);

    println!(
        "n,f,needed,iterations,commitments_F_x_0_avg_ms,commitments_F_i_y_avg_ms,verify_g_F_j_0_avg_ms,recover_g_F_j_0_avg_ms"
    );
    for row in rows {
        println!(
            "{},{},{},{},{:.6},{:.6},{:.6},{:.6}",
            row.n,
            row.f,
            row.needed,
            row.iterations,
            row.commitments_f_x_0_avg_ms,
            row.commitments_f_i_y_avg_ms,
            row.verify_g_f_j_0_avg_ms,
            row.recover_g_f_j_0_avg_ms
        );
    }

    Ok(())
}
