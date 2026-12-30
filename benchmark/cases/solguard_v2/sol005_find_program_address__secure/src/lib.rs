use anchor_lang::prelude::*;
#[program]
pub mod bump_secure {
    use super::*;
    pub fn set_value(ctx: Context<BumpSeed>) -> Result<()> {
        let (_pda, _bump) = Pubkey::find_program_address(&[b"data"], ctx.program_id);
        Ok(())
    }
}
#[derive(Accounts)]
pub struct BumpSeed<'info> {
    pub signer: Signer<'info>,
}
