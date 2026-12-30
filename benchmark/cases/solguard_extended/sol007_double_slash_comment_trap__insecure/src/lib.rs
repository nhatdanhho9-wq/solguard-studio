use anchor_lang::prelude::*;

declare_id!("SoLGuardBench007A1111111111111111111111111");

#[program]
pub mod check_comment_insecure {
    use super::*;

    pub fn read_oracle(ctx: Context<ReadOracle>) -> Result<()> {
        msg!("feed={}", ctx.accounts.pyth_feed.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ReadOracle<'info> {
    // CHECK: double-slash is NOT a Rust doc comment recognized by Anchor
    #[account(address = config.feed)]
    pub pyth_feed: UncheckedAccount<'info>,
    pub config: Account<'info, OracleConfig>,
}

#[account]
pub struct OracleConfig {
    pub feed: Pubkey,
}
