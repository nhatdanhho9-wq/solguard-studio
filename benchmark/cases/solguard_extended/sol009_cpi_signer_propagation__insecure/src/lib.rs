use anchor_lang::prelude::*;
#[program]
pub mod cpi_signer_insecure {
    use super::*;
    pub fn forward_transfer(ctx: Context<Forward>, seed_arg: Vec<u8>) -> Result<()> {
        let seeds: &[&[u8]] = &[seed_arg.as_slice()];
        let signer_seeds = &[seeds];
        let cpi_ctx = CpiContext::new_with_signer(ctx.accounts.target_prog.to_account_info(), (), signer_seeds);
        let _ = cpi_ctx;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Forward<'info> {
    pub authority: Signer<'info>,
    /// CHECK: dynamic target program
    pub target_prog: UncheckedAccount<'info>,
}
